package rules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vatsal-Chaudhary/kraftpilot-cli/pkg/dump"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// ptr returns a pointer to the given string — convenience for optional fields.
func ptr(s string) *string { return &s }

// minimalDump returns a ClusterDump that passes every rule by default.
// Individual test cases override the fields they care about.
func minimalDump() *dump.ClusterDump {
	return &dump.ClusterDump{
		SchemaVersion:     "1",
		ScanTimestamp:     "2026-01-01T00:00:00Z",
		KraftpilotVersion: "0.1.0",
		Cluster: dump.ClusterInfo{
			ClusterID:      "abc-123",
			ControllerMode: "zookeeper",
		},
		ZooKeeper: dump.ZooKeeperInfo{
			ClusterIDFromZK: "abc-123",
			SessionState:    "connected",
		},
		Brokers: []dump.BrokerInfo{
			{
				BrokerID:                   1,
				Host:                       "broker-1",
				Port:                       9092,
				KafkaVersion:               "3.7.0",
				InterBrokerProtocolVersion: "3.7",
				LogDirs: []dump.LogDirInfo{
					{Path: "/data/kafka", Healthy: true, Offline: false},
				},
				Config: map[string]string{},
			},
		},
		Totals: dump.Totals{
			PartitionCount: 1000,
		},
		Security: dump.SecurityInfo{
			ACLBindingCount:    5,
			SASLSCRAMUserCount: 3,
		},
		SchemaRegistry: dump.SchemaRegistryInfo{
			Detected: false,
		},
	}
}

// hasFindingWithSeverity reports whether findings contains at least one entry
// with the given ruleID and severity.
func hasFindingWithSeverity(findings []dump.Finding, ruleID, severity string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID && f.Severity == severity {
			return true
		}
	}
	return false
}

// hasPassed reports whether passed contains an entry for the given ruleID.
func hasPassed(passed []dump.PassedRule, ruleID string) bool {
	for _, p := range passed {
		if p.RuleID == ruleID {
			return true
		}
	}
	return false
}

// findingsForRule returns all findings for a given ruleID.
func findingsForRule(findings []dump.Finding, ruleID string) []dump.Finding {
	var out []dump.Finding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// semver helper tests
// ---------------------------------------------------------------------------

func TestSemverGTE(t *testing.T) {
	cases := []struct {
		name    string
		version string
		floor   string
		want    bool
	}{
		// The key correctness case: string comparison would give wrong answer.
		{"3.10.0 >= 3.9.0 (string comparison trap)", "3.10.0", "3.9.0", true},
		{"3.6.0 >= 3.6.0 (equal)", "3.6.0", "3.6.0", true},
		{"3.6.1 >= 3.6.0", "3.6.1", "3.6.0", true},
		{"3.5.9 < 3.6.0", "3.5.9", "3.6.0", false},
		{"4.0.0 >= 3.6.0", "4.0.0", "3.6.0", true},
		{"3.7.0 >= 3.7.0 (equal patch)", "3.7.0", "3.7.0", true},
		{"3.6.9 < 3.7.0", "3.6.9", "3.7.0", false},
		{"two-part version 3.6 >= 3.6", "3.6", "3.6", true},
		{"two-part version 3.5 < 3.6", "3.5", "3.6", false},
		{"two-part version 3.7 >= 3.6", "3.7", "3.6", true},
		{"malformed input returns false (no panic)", "not-a-version", "3.6.0", false},
		{"empty string returns false (no panic)", "", "3.6.0", false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := semverGTE(tc.version, tc.floor)
			if got != tc.want {
				t.Errorf("semverGTE(%q, %q) = %v, want %v", tc.version, tc.floor, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 1: version-floor
// ---------------------------------------------------------------------------

func TestRuleVersionFloor(t *testing.T) {
	cases := []struct {
		name          string
		brokerVersion string
		wantBlocker   bool
	}{
		{"3.5.9 → BLOCKER (below floor)", "3.5.9", true},
		{"3.6.0 → PASS (exactly at floor)", "3.6.0", false},
		{"3.6.1 → PASS (above floor)", "3.6.1", false},
		{"4.0.0 → PASS (major bump)", "4.0.0", false},
		{"3.7.0 → PASS", "3.7.0", false},
		{"3.10.0 → PASS (semver, not string order)", "3.10.0", false},
		{"2.8.0 → BLOCKER (far below)", "2.8.0", true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Brokers[0].KafkaVersion = tc.brokerVersion

			findings, passed := ruleVersionFloor(d)

			if tc.wantBlocker {
				if !hasFindingWithSeverity(findings, "version-floor", severityBlocker) {
					t.Errorf("expected BLOCKER finding for version %q, got findings=%v passed=%v",
						tc.brokerVersion, findings, passed)
				}
			} else {
				if len(findings) != 0 {
					t.Errorf("expected no findings for version %q, got %v", tc.brokerVersion, findings)
				}
				if !hasPassed(passed, "version-floor") {
					t.Errorf("expected PassedRule for version %q, got %v", tc.brokerVersion, passed)
				}
			}
		})
	}
}

func TestRuleVersionFloor_MixedCluster(t *testing.T) {
	// Broker 1 is below floor; broker 2 is above. Only broker 1 should be flagged.
	d := minimalDump()
	d.Brokers = []dump.BrokerInfo{
		{BrokerID: 1, KafkaVersion: "3.6.0", InterBrokerProtocolVersion: "3.6",
			LogDirs: []dump.LogDirInfo{{Path: "/data", Healthy: true}}, Config: map[string]string{}},
		{BrokerID: 2, KafkaVersion: "3.5.9", InterBrokerProtocolVersion: "3.5",
			LogDirs: []dump.LogDirInfo{{Path: "/data", Healthy: true}}, Config: map[string]string{}},
	}

	findings, _ := ruleVersionFloor(d)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 BLOCKER (broker 2), got %d findings: %v", len(findings), findings)
	}
	if findings[0].AffectedBrokers[0] != 2 {
		t.Errorf("BLOCKER should affect broker 2, got affected=%v", findings[0].AffectedBrokers)
	}
}

// ---------------------------------------------------------------------------
// Rule 2: ibp-mismatch
// ---------------------------------------------------------------------------

func TestRuleIBPMismatch(t *testing.T) {
	cases := []struct {
		name        string
		brokers     []dump.BrokerInfo
		wantBlocker bool
	}{
		{
			name: "all brokers same IBP ≥ 3.6 → PASS",
			brokers: []dump.BrokerInfo{
				{BrokerID: 1, KafkaVersion: "3.7.0", InterBrokerProtocolVersion: "3.7",
					LogDirs: []dump.LogDirInfo{}, Config: map[string]string{}},
				{BrokerID: 2, KafkaVersion: "3.7.0", InterBrokerProtocolVersion: "3.7",
					LogDirs: []dump.LogDirInfo{}, Config: map[string]string{}},
			},
			wantBlocker: false,
		},
		{
			name: "all brokers IBP below 3.6 → BLOCKER",
			brokers: []dump.BrokerInfo{
				{BrokerID: 1, KafkaVersion: "3.5.0", InterBrokerProtocolVersion: "3.5",
					LogDirs: []dump.LogDirInfo{}, Config: map[string]string{}},
			},
			wantBlocker: true,
		},
		{
			name: "mixed IBP versions → BLOCKER (mismatch)",
			brokers: []dump.BrokerInfo{
				{BrokerID: 1, KafkaVersion: "3.7.0", InterBrokerProtocolVersion: "3.6",
					LogDirs: []dump.LogDirInfo{}, Config: map[string]string{}},
				{BrokerID: 2, KafkaVersion: "3.7.0", InterBrokerProtocolVersion: "3.7",
					LogDirs: []dump.LogDirInfo{}, Config: map[string]string{}},
			},
			wantBlocker: true,
		},
		{
			name: "single broker IBP exactly 3.6 → PASS",
			brokers: []dump.BrokerInfo{
				{BrokerID: 1, KafkaVersion: "3.6.0", InterBrokerProtocolVersion: "3.6",
					LogDirs: []dump.LogDirInfo{}, Config: map[string]string{}},
			},
			wantBlocker: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Brokers = tc.brokers

			findings, passed := ruleIBPMismatch(d)

			if tc.wantBlocker {
				if !hasFindingWithSeverity(findings, "ibp-mismatch", severityBlocker) {
					t.Errorf("expected BLOCKER, got findings=%v passed=%v", findings, passed)
				}
			} else {
				if len(findings) != 0 {
					t.Errorf("expected no findings, got %v", findings)
				}
				if !hasPassed(passed, "ibp-mismatch") {
					t.Errorf("expected PassedRule, got %v", passed)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 3: jbod-failure
// ---------------------------------------------------------------------------

func TestRuleJBODFailure(t *testing.T) {
	cases := []struct {
		name             string
		brokerVersion    string
		offlineDirCount  int
		wantSeverity     string // "BLOCKER", "WARNING", or "" for pass
	}{
		{"no offline dirs → PASS", "3.6.0", 0, ""},
		{"offline dir + version 3.6.0 < 3.7 → BLOCKER", "3.6.0", 1, severityBlocker},
		{"offline dir + version 3.6.9 (just below 3.7) → BLOCKER", "3.6.9", 1, severityBlocker},
		{"offline dir + version exactly 3.7.0 → WARNING", "3.7.0", 1, severityWarning},
		{"offline dir + version 3.8.1 > 3.7 → WARNING", "3.8.1", 1, severityWarning},
		{"multiple offline dirs + 3.6.0 → BLOCKER", "3.6.0", 3, severityBlocker},
		{"multiple offline dirs + 3.7.0 → WARNING", "3.7.0", 3, severityWarning},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			var dirs []dump.LogDirInfo
			for i := 0; i < tc.offlineDirCount; i++ {
				dirs = append(dirs, dump.LogDirInfo{
					Path: fmt.Sprintf("/data/kafka-%d", i), Offline: true,
				})
			}
			// Always add one healthy dir so there's at least something.
			dirs = append(dirs, dump.LogDirInfo{Path: "/data/kafka-healthy", Healthy: true})
			d.Brokers[0].KafkaVersion = tc.brokerVersion
			d.Brokers[0].LogDirs = dirs

			findings, passed := ruleJBODFailure(d)

			if tc.wantSeverity == "" {
				if len(findings) != 0 {
					t.Errorf("expected no findings, got %v", findings)
				}
				if !hasPassed(passed, "jbod-failure") {
					t.Errorf("expected PassedRule, got %v", passed)
				}
			} else {
				if !hasFindingWithSeverity(findings, "jbod-failure", tc.wantSeverity) {
					t.Errorf("expected %s finding, got findings=%v passed=%v",
						tc.wantSeverity, findings, passed)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 4: log-message-format-version-present
// ---------------------------------------------------------------------------

func TestRuleLogMessageFormatVersionPresent(t *testing.T) {
	cases := []struct {
		name        string
		fmtVersion  *string
		wantWarning bool
	}{
		{"key present with value → WARNING", ptr("3.6"), true},
		{"key absent (nil) → PASS", nil, false},
		{"key present with [REDACTED] → PASS", ptr("[REDACTED]"), false},
		{"key present with empty string → PASS", ptr(""), false},
		{"key present with 3.7 → WARNING", ptr("3.7"), true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Brokers[0].LogMessageFormatVersion = tc.fmtVersion

			findings, passed := ruleLogMessageFormatVersionPresent(d)

			if tc.wantWarning {
				if !hasFindingWithSeverity(findings, "log-message-format-version-present", severityWarning) {
					t.Errorf("expected WARNING, got findings=%v passed=%v", findings, passed)
				}
			} else {
				if len(findings) != 0 {
					t.Errorf("expected no findings, got %v", findings)
				}
				if !hasPassed(passed, "log-message-format-version-present") {
					t.Errorf("expected PassedRule, got %v", passed)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 5: zk-timeout-configs-flagged
// ---------------------------------------------------------------------------

func TestRuleZKTimeoutConfigsFlagged(t *testing.T) {
	cases := []struct {
		name     string
		config   map[string]string
		wantInfo bool
	}{
		{
			name:     "connection timeout set → INFO",
			config:   map[string]string{"zookeeper.connection.timeout.ms": "10000"},
			wantInfo: true,
		},
		{
			name:     "session timeout set → INFO",
			config:   map[string]string{"zookeeper.session.timeout.ms": "10000"},
			wantInfo: true,
		},
		{
			name: "both timeouts set → INFO",
			config: map[string]string{
				"zookeeper.connection.timeout.ms": "10000",
				"zookeeper.session.timeout.ms":    "10000",
			},
			wantInfo: true,
		},
		{
			name:     "no timeout keys → PASS",
			config:   map[string]string{"bootstrap.servers": "broker1:9092"},
			wantInfo: false,
		},
		{
			name:     "empty config map → PASS",
			config:   map[string]string{},
			wantInfo: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Brokers[0].Config = tc.config

			findings, passed := ruleZKTimeoutConfigsFlagged(d)

			if tc.wantInfo {
				if !hasFindingWithSeverity(findings, "zk-timeout-configs-flagged", severityInfo) {
					t.Errorf("expected INFO finding, got findings=%v passed=%v", findings, passed)
				}
			} else {
				if len(findings) != 0 {
					t.Errorf("expected no findings, got %v", findings)
				}
				if !hasPassed(passed, "zk-timeout-configs-flagged") {
					t.Errorf("expected PassedRule, got %v", passed)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 6: schema-registry-bootstrap-check
// ---------------------------------------------------------------------------

func TestRuleSchemaRegistryBootstrapCheck(t *testing.T) {
	cases := []struct {
		name          string
		sr            dump.SchemaRegistryInfo
		wantSeverity  string // "WARNING", "INFO", or "" for pass
	}{
		{
			name:         "not detected → PASS",
			sr:           dump.SchemaRegistryInfo{Detected: false},
			wantSeverity: "",
		},
		{
			name: "detected, single-broker address → WARNING",
			sr: dump.SchemaRegistryInfo{
				Detected:           true,
				ConfigKeysFound:    []string{"confluent.schema.registry.url"},
				BootstrapAddresses: []string{"broker1:9092"},
			},
			wantSeverity: severityWarning,
		},
		{
			name: "detected, multi-broker address → PASS",
			sr: dump.SchemaRegistryInfo{
				Detected:           true,
				ConfigKeysFound:    []string{"confluent.schema.registry.url"},
				BootstrapAddresses: []string{"broker1:9092,broker2:9092,broker3:9092"},
			},
			wantSeverity: "",
		},
		{
			name: "detected, no bootstrap addresses → INFO",
			sr: dump.SchemaRegistryInfo{
				Detected:           true,
				ConfigKeysFound:    []string{"confluent.schema.registry.url"},
				BootstrapAddresses: []string{},
			},
			wantSeverity: severityInfo,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.SchemaRegistry = tc.sr

			findings, passed := ruleSchemaRegistryBootstrapCheck(d)

			if tc.wantSeverity == "" {
				if len(findings) != 0 {
					t.Errorf("expected no findings, got %v", findings)
				}
				if !hasPassed(passed, "schema-registry-bootstrap-check") {
					t.Errorf("expected PassedRule, got %v", passed)
				}
			} else {
				if !hasFindingWithSeverity(findings, "schema-registry-bootstrap-check", tc.wantSeverity) {
					t.Errorf("expected %s finding, got findings=%v passed=%v",
						tc.wantSeverity, findings, passed)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 7: acl-count-snapshot (always INFO, exactly one finding)
// ---------------------------------------------------------------------------

func TestRuleACLCountSnapshot(t *testing.T) {
	cases := []struct {
		name     string
		aclCount int
	}{
		{"zero ACLs → INFO", 0},
		{"some ACLs → INFO", 42},
		{"large count → INFO", 10000},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Security.ACLBindingCount = tc.aclCount

			findings, passed := ruleACLCountSnapshot(d)

			if len(findings) != 1 {
				t.Fatalf("expected exactly 1 finding, got %d: %v", len(findings), findings)
			}
			if findings[0].Severity != severityInfo {
				t.Errorf("expected INFO severity, got %q", findings[0].Severity)
			}
			if findings[0].RuleID != "acl-count-snapshot" {
				t.Errorf("expected rule_id acl-count-snapshot, got %q", findings[0].RuleID)
			}
			if len(passed) != 0 {
				t.Errorf("snapshot rule should not emit PassedRules, got %v", passed)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 8: scram-user-count-snapshot (always INFO, exactly one finding)
// ---------------------------------------------------------------------------

func TestRuleSCRAMUserCountSnapshot(t *testing.T) {
	cases := []struct {
		name      string
		userCount int
	}{
		{"zero users → INFO", 0},
		{"some users → INFO", 7},
		{"large count → INFO", 5000},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Security.SASLSCRAMUserCount = tc.userCount

			findings, passed := ruleSCRAMUserCountSnapshot(d)

			if len(findings) != 1 {
				t.Fatalf("expected exactly 1 finding, got %d: %v", len(findings), findings)
			}
			if findings[0].Severity != severityInfo {
				t.Errorf("expected INFO severity, got %q", findings[0].Severity)
			}
			if findings[0].RuleID != "scram-user-count-snapshot" {
				t.Errorf("expected rule_id scram-user-count-snapshot, got %q", findings[0].RuleID)
			}
			if len(passed) != 0 {
				t.Errorf("snapshot rule should not emit PassedRules, got %v", passed)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Rule 9: controller-quorum-sizing (heuristic, always INFO)
// ---------------------------------------------------------------------------

func TestRuleControllerQuorumSizing(t *testing.T) {
	// Save and restore globals so test cases can override them independently.
	origLow := LowPartitionThreshold
	origHigh := HighPartitionThreshold
	defer func() {
		LowPartitionThreshold = origLow
		HighPartitionThreshold = origHigh
	}()

	// Use the spec defaults for all test cases.
	LowPartitionThreshold = 25_000
	HighPartitionThreshold = 100_000

	cases := []struct {
		name               string
		partitionCount     int
		wantDescContains   string
	}{
		{
			name:             "1,000 partitions → 3-node combined acceptable",
			partitionCount:   1_000,
			wantDescContains: "combined broker/controller",
		},
		{
			name:             "24,999 partitions → 3-node (just below low threshold)",
			partitionCount:   24_999,
			wantDescContains: "combined broker/controller",
		},
		{
			name:             "25,000 partitions → dedicated 3-node (at low threshold)",
			partitionCount:   25_000,
			wantDescContains: "dedicated",
		},
		{
			name:             "99,999 partitions → dedicated 3-node (just below high threshold)",
			partitionCount:   99_999,
			wantDescContains: "dedicated",
		},
		{
			name:             "100,000 partitions → dedicated 3- or 5-node (at high threshold)",
			partitionCount:   100_000,
			wantDescContains: "3- or 5-node",
		},
		{
			name:             "1,000,000 partitions → 3- or 5-node",
			partitionCount:   1_000_000,
			wantDescContains: "3- or 5-node",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.Totals.PartitionCount = tc.partitionCount

			findings, passed := ruleControllerQuorumSizing(d)

			if len(findings) != 1 {
				t.Fatalf("expected exactly 1 INFO finding, got %d", len(findings))
			}
			f := findings[0]
			if f.Severity != severityInfo {
				t.Errorf("expected INFO severity, got %q", f.Severity)
			}
			if !strings.Contains(f.Description, tc.wantDescContains) {
				t.Errorf("description %q does not contain %q", f.Description, tc.wantDescContains)
			}
			if len(passed) != 0 {
				t.Errorf("sizing rule should not emit PassedRules, got %v", passed)
			}
		})
	}
}

func TestRuleControllerQuorumSizing_ThresholdOverride(t *testing.T) {
	// Verify thresholds are truly vars: override them and check all three
	// branches remain reachable with different values.
	origLow := LowPartitionThreshold
	origHigh := HighPartitionThreshold
	defer func() {
		LowPartitionThreshold = origLow
		HighPartitionThreshold = origHigh
	}()

	LowPartitionThreshold = 100
	HighPartitionThreshold = 500

	branches := []struct {
		count int
		want  string
	}{
		{50, "combined broker/controller"},  // < 100
		{200, "dedicated"},                  // 100 ≤ n < 500
		{500, "3- or 5-node"},               // ≥ 500
	}
	for _, b := range branches {
		d := minimalDump()
		d.Totals.PartitionCount = b.count
		findings, _ := ruleControllerQuorumSizing(d)
		if len(findings) != 1 || !strings.Contains(findings[0].Description, b.want) {
			t.Errorf("partition count %d: expected description to contain %q, got %q",
				b.count, b.want, findings[0].Description)
		}
	}
}

// ---------------------------------------------------------------------------
// Rule 10: cluster-id-mismatch
// ---------------------------------------------------------------------------

func TestRuleClusterIDMismatch(t *testing.T) {
	cases := []struct {
		name        string
		zkID        string
		adminID     string
		wantBlocker bool
		wantPassed  bool
	}{
		{
			name:        "IDs match → PASS",
			zkID:        "cluster-xyz",
			adminID:     "cluster-xyz",
			wantBlocker: false,
			wantPassed:  true,
		},
		{
			name:        "IDs differ → BLOCKER",
			zkID:        "cluster-xyz",
			adminID:     "random-new-id",
			wantBlocker: true,
			wantPassed:  false,
		},
		{
			name:        "ZK ID is empty → PASS (can't compare, scan incomplete)",
			zkID:        "",
			adminID:     "cluster-xyz",
			wantBlocker: false,
			wantPassed:  true,
		},
		{
			name:        "admin ID is empty → PASS (can't compare, scan incomplete)",
			zkID:        "cluster-xyz",
			adminID:     "",
			wantBlocker: false,
			wantPassed:  true,
		},
		{
			name:        "both empty → PASS",
			zkID:        "",
			adminID:     "",
			wantBlocker: false,
			wantPassed:  true,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			d := minimalDump()
			d.ZooKeeper.ClusterIDFromZK = tc.zkID
			d.Cluster.ClusterID = tc.adminID

			findings, passed := ruleClusterIDMismatch(d)

			if tc.wantBlocker {
				if !hasFindingWithSeverity(findings, "cluster-id-mismatch", severityBlocker) {
					t.Errorf("expected BLOCKER, got findings=%v passed=%v", findings, passed)
				}
			}
			if tc.wantPassed {
				if !hasPassed(passed, "cluster-id-mismatch") {
					t.Errorf("expected PassedRule, got findings=%v passed=%v", findings, passed)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Run() integration: correct routing to severity buckets
// ---------------------------------------------------------------------------

func TestRunRoutesFindings(t *testing.T) {
	// Build a dump that deliberately triggers:
	//   - version-floor BLOCKER (broker 2 at 3.5.0)
	//   - log-message-format-version-present WARNING (broker 1)
	//   - acl-count-snapshot INFO (always)
	//   - scram-user-count-snapshot INFO (always)
	//   - controller-quorum-sizing INFO (always)
	//   - cluster-id-mismatch BLOCKER (IDs differ)

	d := minimalDump()
	d.Cluster.ClusterID = "admin-id"
	d.ZooKeeper.ClusterIDFromZK = "zk-id" // mismatch → BLOCKER

	d.Brokers = []dump.BrokerInfo{
		{
			BrokerID:                   1,
			KafkaVersion:               "3.7.0",
			InterBrokerProtocolVersion: "3.7",
			LogMessageFormatVersion:    ptr("3.6"), // WARNING
			LogDirs:                    []dump.LogDirInfo{{Path: "/data", Healthy: true}},
			Config:                     map[string]string{},
		},
		{
			BrokerID:                   2,
			KafkaVersion:               "3.5.0", // BLOCKER
			InterBrokerProtocolVersion: "3.5",
			LogDirs:                    []dump.LogDirInfo{{Path: "/data", Healthy: true}},
			Config:                     map[string]string{},
		},
	}

	results := Run(d)

	if len(results.HardBlockers) == 0 {
		t.Error("expected at least one HardBlocker")
	}
	if len(results.Warnings) == 0 {
		t.Error("expected at least one Warning")
	}
	if len(results.Info) == 0 {
		t.Error("expected at least one Info finding")
	}
}

func TestRunCleanCluster(t *testing.T) {
	// A perfectly clean cluster should produce no BLOCKERs and no WARNINGs.
	d := minimalDump()

	results := Run(d)

	if len(results.HardBlockers) != 0 {
		t.Errorf("clean cluster: expected 0 HardBlockers, got %v", results.HardBlockers)
	}
	if len(results.Warnings) != 0 {
		t.Errorf("clean cluster: expected 0 Warnings, got %v", results.Warnings)
	}
	if len(results.Passed) == 0 {
		t.Error("clean cluster: expected at least some PassedRules")
	}
}

func TestRunNeverNilSlices(t *testing.T) {
	// VerificationResults slices must never be nil — the schema requires [].
	results := Run(minimalDump())

	if results.HardBlockers == nil {
		t.Error("HardBlockers must not be nil")
	}
	if results.Warnings == nil {
		t.Error("Warnings must not be nil")
	}
	if results.Info == nil {
		t.Error("Info must not be nil")
	}
	if results.Passed == nil {
		t.Error("Passed must not be nil")
	}
}

