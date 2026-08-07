//go:build integration

// Package integration contains end-to-end tests for the kraftpilot-cli
// scanner + rules engine pipeline. These tests read dump files produced by
// scripts/inttest.sh against a live Docker Compose environment and assert on
// the JSON content — they do NOT connect to ZooKeeper or Kafka themselves.
//
// Run with:
//
//	go test ./internal/integration/... -v -tags integration
//
// If a dump file is absent (i.e. the test is executed outside the Docker
// environment without running inttest.sh first), each test calls t.Skip()
// with a clear message rather than failing.
package integration

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Vatsal-Chaudhary/kraftpilot-cli/pkg/dump"
)

// ────────────────────────────────────────────────────────────────────────────
// Constants — change these if inttest.sh paths are updated.
// ────────────────────────────────────────────────────────────────────────────
const (
	cleanDumpPath = "/tmp/clean_dump.json"
	dirtyDumpPath = "/tmp/dirty_dump.json"
)

// ────────────────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────────────────

// loadDump reads and unmarshals a ClusterDump from path.
// If the file does not exist it calls t.Skip with a descriptive message.
func loadDump(t *testing.T, path string) *dump.ClusterDump {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Skipf("dump file not found: %s — run scripts/inttest.sh first", path)
	}
	if err != nil {
		t.Fatalf("read dump %s: %v", path, err)
	}

	var d dump.ClusterDump
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatalf("unmarshal dump %s: %v", path, err)
	}
	return &d
}

// findingsWithRuleID returns all findings (across hard_blockers, warnings, and
// info) that have the given rule_id.
func findingsWithRuleID(vr dump.VerificationResults, ruleID string) []dump.Finding {
	var out []dump.Finding
	for _, f := range vr.HardBlockers {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	for _, f := range vr.Warnings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	for _, f := range vr.Info {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

// credentialSubstrings is the deny-list used by the sanitizer; we check that
// none of these appear as a plain-text config value.
var credentialSubstrings = []string{
	"password", "secret", "jaas", "keystore",
}

// looksLikeCredential reports whether s appears to be an unsanitized
// credential value (i.e. not the "[REDACTED]" sentinel and containing a
// deny-list substring).
func looksLikeCredential(s string) bool {
	if s == "[REDACTED]" || s == "" {
		return false
	}
	lower := strings.ToLower(s)
	for _, sub := range credentialSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// ────────────────────────────────────────────────────────────────────────────
// Test 1: clean broker dump is structurally valid with no blockers/warnings
// ────────────────────────────────────────────────────────────────────────────

// TestCleanBrokerScanProducesValidDump verifies that scanning the intentionally
// clean broker produces a structurally valid dump with:
//   - schema_version == "1"
//   - at least one broker
//   - zero hard blockers
//   - zero warnings
//   - at least one passed rule
func TestCleanBrokerScanProducesValidDump(t *testing.T) {
	d := loadDump(t, cleanDumpPath)

	// schema_version must be "1" (set by scanner.Scan()).
	// Note: the spec says "1", not "1.0".
	if d.SchemaVersion != "1" {
		t.Errorf("schema_version: got %q, want %q", d.SchemaVersion, "1")
	}

	// The clean broker must appear in the broker list.
	if len(d.Brokers) == 0 {
		t.Error("brokers: expected at least one broker, got none")
	}

	vr := d.VerificationResults

	// No hard blockers expected from a clean cluster.
	if len(vr.HardBlockers) != 0 {
		t.Errorf("hard_blockers: expected 0, got %d:", len(vr.HardBlockers))
		for _, f := range vr.HardBlockers {
			t.Logf("  BLOCKER rule_id=%s: %s", f.RuleID, f.Description)
		}
	}

	// No warnings expected from a clean cluster.
	if len(vr.Warnings) != 0 {
		t.Errorf("warnings: expected 0, got %d:", len(vr.Warnings))
		for _, f := range vr.Warnings {
			t.Logf("  WARNING rule_id=%s: %s", f.RuleID, f.Description)
		}
	}

	// At least some rules must have passed.
	if len(vr.Passed) == 0 {
		t.Error("passed rules: expected at least one passed rule, got none")
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Test 2: dirty broker dump triggers exactly the expected rules
// ────────────────────────────────────────────────────────────────────────────

// TestDirtyBrokerTriggersExpectedRules verifies that the "kafka-bad" broker,
// configured with deliberate misconfigurations, produces findings for:
//   - "log-message-format-version-present" at WARNING severity
//   - "zk-timeout-configs-flagged" at INFO severity
//
// It also asserts that the version-floor rule does NOT fire — kafka-bad is
// still Confluent Platform 7.6 (Kafka 3.6.x), which is above the floor.
func TestDirtyBrokerTriggersExpectedRules(t *testing.T) {
	d := loadDump(t, dirtyDumpPath)

	vr := d.VerificationResults

	// ── log-message-format-version-present must be present as WARNING ────
	lmfvFindings := findingsWithRuleID(vr, "log-message-format-version-present")
	if len(lmfvFindings) == 0 {
		t.Error("expected finding with rule_id=log-message-format-version-present, got none")
	} else {
		for _, f := range lmfvFindings {
			if f.Severity != "WARNING" {
				t.Errorf("log-message-format-version-present: got severity %q, want WARNING", f.Severity)
			}
		}
	}

	// ── zk-timeout-configs-flagged must be present as INFO ──────────────
	zkTOFindings := findingsWithRuleID(vr, "zk-timeout-configs-flagged")
	if len(zkTOFindings) == 0 {
		t.Error("expected finding with rule_id=zk-timeout-configs-flagged, got none")
	} else {
		for _, f := range zkTOFindings {
			if f.Severity != "INFO" {
				t.Errorf("zk-timeout-configs-flagged: got severity %q, want INFO", f.Severity)
			}
		}
	}

	// ── no hard blockers: kafka-bad is CP 7.6 → version-floor passes ────
	if len(vr.HardBlockers) != 0 {
		t.Errorf("hard_blockers: expected 0 (kafka-bad is ≥ 3.6.0), got %d:", len(vr.HardBlockers))
		for _, f := range vr.HardBlockers {
			t.Logf("  BLOCKER rule_id=%s: %s", f.RuleID, f.Description)
		}
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Test 3: credential sanitizer ran and left no plaintext secrets
// ────────────────────────────────────────────────────────────────────────────

// TestSanitizationReportPresent verifies that:
//   - the sanitization_report field is present (non-zero value; struct is never
//     nil in Go but RedactedKeys must be a non-nil slice).
//   - no value in any broker's config map looks like an unsanitized credential.
func TestSanitizationReportPresent(t *testing.T) {
	d := loadDump(t, cleanDumpPath)

	// RedactedKeys is initialised to []string{} by the scanner, so it must be
	// non-nil — a nil slice would indicate the sanitisation report was never
	// populated.
	if d.SanitizationReport.RedactedKeys == nil {
		t.Error("sanitization_report.redacted_keys is nil; expected an initialised (possibly empty) slice")
	}

	// Walk every broker's config map and assert no value looks like a credential.
	for _, b := range d.Brokers {
		for k, v := range b.Config {
			if looksLikeCredential(v) {
				t.Errorf(
					"broker %d config key %q has a value that looks like an unsanitized credential (value starts with %q…)",
					b.BrokerID, k, truncate(v, 20),
				)
			}
		}
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Test 4: acl-count-snapshot finding is always present
// ────────────────────────────────────────────────────────────────────────────

// TestACLSnapshotAlwaysPresent verifies that the rules engine emits exactly one
// finding with rule_id "acl-count-snapshot" and severity INFO in every dump.
// This rule always fires unconditionally (it records a baseline, not an error).
func TestACLSnapshotAlwaysPresent(t *testing.T) {
	for _, path := range []string{cleanDumpPath, dirtyDumpPath} {
		path := path // capture for parallel sub-tests if ever added
		t.Run(path, func(t *testing.T) {
			d := loadDump(t, path)

			findings := findingsWithRuleID(d.VerificationResults, "acl-count-snapshot")
			if len(findings) != 1 {
				t.Errorf("%s: expected exactly 1 acl-count-snapshot finding, got %d", path, len(findings))
				return
			}
			if findings[0].Severity != "INFO" {
				t.Errorf("%s: acl-count-snapshot severity: got %q, want INFO", path, findings[0].Severity)
			}
		})
	}
}

// ────────────────────────────────────────────────────────────────────────────
// Minor helpers
// ────────────────────────────────────────────────────────────────────────────

// truncate returns the first n bytes of s followed by "…" if s is longer.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
