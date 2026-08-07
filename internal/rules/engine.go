// Package rules implements Component C — the Verification Matrix rules engine.
// It takes a *dump.ClusterDump as input and returns a dump.VerificationResults
// containing categorised findings.
//
// This package has no external network calls and no I/O. It operates entirely
// on the in-memory ClusterDump struct. All rules run to completion even when
// earlier rules have already emitted BLOCKERs — the full picture is more
// useful than stopping at the first error.
//
// Public surface: Run().
// Every other identifier in this package is unexported.
package rules

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Vatsal-Chaudhary/kraftpilot-cli/pkg/dump"
)

// Severity constants used internally to classify findings.
const (
	severityBlocker = "BLOCKER"
	severityWarning = "WARNING"
	severityInfo    = "INFO"
)

// LowPartitionThreshold is the partition count below which a combined
// broker/controller deployment is considered acceptable for non-production.
//
// Provisional default. Not an Apache specification or validated benchmark.
// Must be revised with real customer data gathered during GTM phases A and B.
var LowPartitionThreshold = 25_000

// HighPartitionThreshold is the partition count above which a 3- or 5-node
// dedicated controller quorum with independent IOPS is recommended.
//
// Provisional default. Not an Apache specification or validated benchmark.
// Must be revised with real customer data gathered during GTM phases A and B.
var HighPartitionThreshold = 100_000

// Run evaluates every rule in the Verification Matrix against the supplied
// ClusterDump and returns a fully populated VerificationResults. The returned
// value always has non-nil slices for all four categories.
func Run(d *dump.ClusterDump) dump.VerificationResults {
	results := dump.VerificationResults{
		HardBlockers: []dump.Finding{},
		Warnings:     []dump.Finding{},
		Info:         []dump.Finding{},
		Passed:       []dump.PassedRule{},
	}

	type ruleFunc func(*dump.ClusterDump) ([]dump.Finding, []dump.PassedRule)

	rules := []ruleFunc{
		ruleVersionFloor,
		ruleIBPMismatch,
		ruleJBODFailure,
		ruleLogMessageFormatVersionPresent,
		ruleZKTimeoutConfigsFlagged,
		ruleSchemaRegistryBootstrapCheck,
		ruleACLCountSnapshot,
		ruleSCRAMUserCountSnapshot,
		ruleControllerQuorumSizing,
		ruleClusterIDMismatch,
	}

	for _, rule := range rules {
		findings, passed := rule(d)
		for _, f := range findings {
			switch f.Severity {
			case severityBlocker:
				results.HardBlockers = append(results.HardBlockers, f)
			case severityWarning:
				results.Warnings = append(results.Warnings, f)
			case severityInfo:
				results.Info = append(results.Info, f)
			}
		}
		results.Passed = append(results.Passed, passed...)
	}

	return results
}

// ---------------------------------------------------------------------------
// semver helpers
// ---------------------------------------------------------------------------

// semverGTE reports whether version >= floor. Both strings must be in
// "major.minor.patch" or "major.minor" format (e.g. "3.6", "3.6.0", "3.10.1").
// Missing patch components are treated as zero.
// Malformed inputs return false (defensive — never panic).
func semverGTE(version, floor string) bool {
	vParts := parseSemver(version)
	fParts := parseSemver(floor)
	for i := 0; i < 3; i++ {
		if vParts[i] > fParts[i] {
			return true
		}
		if vParts[i] < fParts[i] {
			return false
		}
	}
	return true // equal
}

// parseSemver parses a "major.minor.patch" or "major.minor" string into a
// [3]int array. Unknown or malformed segments default to 0.
func parseSemver(s string) [3]int {
	parts := strings.SplitN(s, ".", 3)
	var out [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil {
			out[i] = n
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Rule 1: version-floor
// ---------------------------------------------------------------------------

// ruleVersionFloor emits a BLOCKER for every broker running Kafka < 3.6.0.
// Uses semver comparison so that "3.10.0" correctly exceeds "3.9.0".
func ruleVersionFloor(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const (
		ruleID    = "version-floor"
		floor     = "3.6.0"
		remHint   = "Upgrade all brokers to at least Kafka 3.6.0 before attempting migration."
	)

	var findings []dump.Finding
	for _, b := range d.Brokers {
		if !semverGTE(b.KafkaVersion, floor) {
			findings = append(findings, dump.Finding{
				RuleID:   ruleID,
				Severity: severityBlocker,
				Description: fmt.Sprintf(
					"Broker %d is running Kafka %s, below the minimum supported version 3.6.0 (Confluent Platform 7.6) for KIP-866 migration.",
					b.BrokerID, b.KafkaVersion,
				),
				AffectedBrokers: []int{b.BrokerID},
				RemediationHint: remHint,
			})
		}
	}

	if len(findings) > 0 {
		return findings, nil
	}
	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: "All brokers are running Kafka ≥ 3.6.0.",
	}}
}

// ---------------------------------------------------------------------------
// Rule 2: ibp-mismatch
// ---------------------------------------------------------------------------

// ruleIBPMismatch emits a BLOCKER when inter-broker protocol versions differ
// across brokers, or when any broker's IBP version is below 3.6.
func ruleIBPMismatch(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const (
		ruleID  = "ibp-mismatch"
		floor   = "3.6"
		remHint = "Set inter.broker.protocol.version to the same value (≥3.6) across all brokers and perform a rolling restart before starting migration."
	)

	if len(d.Brokers) == 0 {
		return nil, []dump.PassedRule{{RuleID: ruleID, Description: "No brokers to evaluate."}}
	}

	var findings []dump.Finding

	// Check floor per broker.
	for _, b := range d.Brokers {
		if !semverGTE(b.InterBrokerProtocolVersion, floor) {
			findings = append(findings, dump.Finding{
				RuleID:   ruleID,
				Severity: severityBlocker,
				Description: fmt.Sprintf(
					"Broker %d has inter.broker.protocol.version=%s, below the required 3.6. Migration requires IBP ≥ 3.6 on all brokers.",
					b.BrokerID, b.InterBrokerProtocolVersion,
				),
				AffectedBrokers: []int{b.BrokerID},
				RemediationHint: remHint,
			})
		}
	}

	// Check consistency across all brokers.
	versionSet := make(map[string][]int) // ibp version → []broker IDs
	for _, b := range d.Brokers {
		versionSet[b.InterBrokerProtocolVersion] = append(
			versionSet[b.InterBrokerProtocolVersion], b.BrokerID,
		)
	}
	if len(versionSet) > 1 {
		// Build "brokerID: version" summary.
		var parts []string
		for _, b := range d.Brokers {
			parts = append(parts, fmt.Sprintf("%d: %s", b.BrokerID, b.InterBrokerProtocolVersion))
		}
		var allIDs []int
		for _, b := range d.Brokers {
			allIDs = append(allIDs, b.BrokerID)
		}
		findings = append(findings, dump.Finding{
			RuleID:   ruleID,
			Severity: severityBlocker,
			Description: fmt.Sprintf(
				"Inter-broker protocol versions are inconsistent across the cluster: {%s}. All brokers must agree on the same IBP version before migration.",
				strings.Join(parts, ", "),
			),
			AffectedBrokers: allIDs,
			RemediationHint: remHint,
		})
	}

	if len(findings) > 0 {
		return findings, nil
	}
	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: "All brokers share the same inter-broker protocol version ≥ 3.6.",
	}}
}

// ---------------------------------------------------------------------------
// Rule 3: jbod-failure
// ---------------------------------------------------------------------------

// ruleJBODFailure emits a BLOCKER (Kafka < 3.7.0) or WARNING (Kafka ≥ 3.7.0)
// for every broker that has at least one offline log directory.
func ruleJBODFailure(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const (
		ruleID      = "jbod-failure"
		jbodFloor   = "3.7.0"
		remHintBLKR = "Bring the offline log directory back online or remove it from log.dirs and perform a leader election for any affected partitions before starting migration."
	)

	var findings []dump.Finding
	for _, b := range d.Brokers {
		var offlinePaths []string
		for _, dir := range b.LogDirs {
			if dir.Offline {
				offlinePaths = append(offlinePaths, dir.Path)
			}
		}
		if len(offlinePaths) == 0 {
			continue
		}

		pathList := strings.Join(offlinePaths, ", ")
		if !semverGTE(b.KafkaVersion, jbodFloor) {
			findings = append(findings, dump.Finding{
				RuleID:   ruleID,
				Severity: severityBlocker,
				Description: fmt.Sprintf(
					"Broker %d has offline log directories: %s. JBOD directory failures are a hard blocker for migration below Kafka 3.7.0 (see KAFKA-16431). Repair or decommission the affected log directory before proceeding.",
					b.BrokerID, pathList,
				),
				AffectedBrokers: []int{b.BrokerID},
				RemediationHint: remHintBLKR,
			})
		} else {
			findings = append(findings, dump.Finding{
				RuleID:   ruleID,
				Severity: severityWarning,
				Description: fmt.Sprintf(
					"Broker %d has offline log directories: %s. Kafka 3.7+ has early-access JBOD migration support (KIP-858), but this is not yet production-hardened. Repair the offline directory before migration if possible.",
					b.BrokerID, pathList,
				),
				AffectedBrokers: []int{b.BrokerID},
				RemediationHint: "Repair or decommission the offline log directory before migration where possible.",
			})
		}
	}

	if len(findings) > 0 {
		return findings, nil
	}
	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: "No offline log directories detected on any broker.",
	}}
}

// ---------------------------------------------------------------------------
// Rule 4: log-message-format-version-present
// ---------------------------------------------------------------------------

// ruleLogMessageFormatVersionPresent emits a WARNING for every broker that
// has log.message.format.version set to a non-empty, non-redacted value.
// The key has no KRaft equivalent and causes broker startup failure after
// Phase 4 finalization if left in place.
func ruleLogMessageFormatVersionPresent(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const (
		ruleID  = "log-message-format-version-present"
		remHint = "Remove log.message.format.version from every broker's server.properties before the Phase 4 finalization restart."
	)

	var findings []dump.Finding
	for _, b := range d.Brokers {
		if b.LogMessageFormatVersion == nil {
			continue
		}
		val := *b.LogMessageFormatVersion
		if val == "" || val == "[REDACTED]" {
			continue
		}
		findings = append(findings, dump.Finding{
			RuleID:   ruleID,
			Severity: severityWarning,
			Description: fmt.Sprintf(
				"Broker %d has log.message.format.version=%s set. This config key has no KRaft equivalent and will cause broker startup failure if present after Phase 4 cutover.",
				b.BrokerID, val,
			),
			AffectedBrokers: []int{b.BrokerID},
			RemediationHint: remHint,
		})
	}

	if len(findings) > 0 {
		return findings, nil
	}
	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: "log.message.format.version is not set on any broker.",
	}}
}

// ---------------------------------------------------------------------------
// Rule 5: zk-timeout-configs-flagged
// ---------------------------------------------------------------------------

// ruleZKTimeoutConfigsFlagged emits an INFO finding for every broker that has
// zookeeper.connection.timeout.ms or zookeeper.session.timeout.ms set.
// These keys must be removed only at Phase 4 — removing them earlier breaks
// ZooKeeper connectivity during the dual-write phase.
func ruleZKTimeoutConfigsFlagged(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const ruleID = "zk-timeout-configs-flagged"

	targetKeys := []string{
		"zookeeper.connection.timeout.ms",
		"zookeeper.session.timeout.ms",
	}

	var findings []dump.Finding
	for _, b := range d.Brokers {
		var found []string
		for _, k := range targetKeys {
			if _, ok := b.Config[k]; ok {
				found = append(found, k)
			}
		}
		if len(found) == 0 {
			continue
		}
		findings = append(findings, dump.Finding{
			RuleID:   ruleID,
			Severity: severityInfo,
			Description: fmt.Sprintf(
				"Broker %d has ZooKeeper timeout configs set (%s). These must be removed only at Phase 4 — removing them earlier will break ZooKeeper connectivity during the dual-write phase.",
				b.BrokerID, strings.Join(found, ", "),
			),
			AffectedBrokers: []int{b.BrokerID},
		})
	}

	if len(findings) > 0 {
		return findings, nil
	}
	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: "No ZooKeeper timeout configs detected (zookeeper.connection.timeout.ms / zookeeper.session.timeout.ms).",
	}}
}

// ---------------------------------------------------------------------------
// Rule 6: schema-registry-bootstrap-check
// ---------------------------------------------------------------------------

// ruleSchemaRegistryBootstrapCheck emits a WARNING when Schema Registry is
// detected and any of its bootstrap addresses references only a single broker.
// A single-broker address risks connectivity loss during Phase 3 rolling
// restarts.
func ruleSchemaRegistryBootstrapCheck(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const (
		ruleID  = "schema-registry-bootstrap-check"
		remHint = "Configure Schema Registry to use the full broker bootstrap list (comma-separated) to avoid connectivity loss during Phase 3 rolling restarts."
	)

	if !d.SchemaRegistry.Detected {
		return nil, []dump.PassedRule{{
			RuleID:      ruleID,
			Description: "Schema Registry not detected; rule does not apply.",
		}}
	}

	keys := strings.Join(d.SchemaRegistry.ConfigKeysFound, ", ")

	// If we detected Schema Registry but found no parseable addresses, emit
	// INFO — we cannot verify without the value.
	if len(d.SchemaRegistry.BootstrapAddresses) == 0 {
		return []dump.Finding{{
			RuleID:   ruleID,
			Severity: severityInfo,
			Description: fmt.Sprintf(
				"Schema Registry is detected (config keys: %s) but no bootstrap addresses could be extracted (values may be redacted). Cannot verify multi-broker bootstrap configuration.",
				keys,
			),
			AffectedBrokers: []int{},
		}}, nil
	}

	var findings []dump.Finding
	for _, addr := range d.SchemaRegistry.BootstrapAddresses {
		// A comma-separated list means multiple brokers.
		if !strings.Contains(addr, ",") {
			findings = append(findings, dump.Finding{
				RuleID:   ruleID,
				Severity: severityWarning,
				Description: fmt.Sprintf(
					"Schema Registry is detected (config keys: %s) and appears to use a single broker bootstrap address (%q). During Phase 3's rolling restarts, the broker it's pointed at may restart, causing Schema Registry to lose connectivity temporarily. Configure Schema Registry to use the full broker bootstrap list.",
					keys, addr,
				),
				AffectedBrokers: []int{},
				RemediationHint: remHint,
			})
		}
	}

	if len(findings) > 0 {
		return findings, nil
	}
	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: "Schema Registry bootstrap addresses reference multiple brokers.",
	}}
}

// ---------------------------------------------------------------------------
// Rule 7: acl-count-snapshot
// ---------------------------------------------------------------------------

// ruleACLCountSnapshot always emits exactly one INFO finding recording the
// pre-migration ACL binding count as a baseline for post-Phase-3 verification.
func ruleACLCountSnapshot(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const ruleID = "acl-count-snapshot"

	return []dump.Finding{{
		RuleID:   ruleID,
		Severity: severityInfo,
		Description: fmt.Sprintf(
			"Pre-migration ACL snapshot: %d ACL bindings recorded from ZooKeeper. "+
				"Re-run after Phase 3 dual-write closes and compare counts. "+
				"Any mismatch is a hard blocker on proceeding to Phase 4.",
			d.Security.ACLBindingCount,
		),
		AffectedBrokers: []int{},
	}}, nil
}

// ---------------------------------------------------------------------------
// Rule 8: scram-user-count-snapshot
// ---------------------------------------------------------------------------

// ruleSCRAMUserCountSnapshot always emits exactly one INFO finding recording
// the pre-migration SASL/SCRAM user count as a baseline for post-Phase-3
// verification. Znode values are never read; only child node names are counted.
func ruleSCRAMUserCountSnapshot(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const ruleID = "scram-user-count-snapshot"

	return []dump.Finding{{
		RuleID:   ruleID,
		Severity: severityInfo,
		Description: fmt.Sprintf(
			"Pre-migration SCRAM snapshot: %d SASL/SCRAM users found in ZooKeeper /config/users/. "+
				"Re-run after Phase 3 dual-write closes and compare counts. "+
				"Any mismatch is a hard blocker on proceeding to Phase 4.",
			d.Security.SASLSCRAMUserCount,
		),
		AffectedBrokers: []int{},
	}}, nil
}

// ---------------------------------------------------------------------------
// Rule 9: controller-quorum-sizing
// ---------------------------------------------------------------------------

// ruleControllerQuorumSizing always emits one INFO recommendation based on
// total partition count. Uses LowPartitionThreshold and HighPartitionThreshold,
// which are package-level vars so tests and future config flags can override them.
//
// These thresholds are provisional defaults — not an Apache spec or benchmark.
func ruleControllerQuorumSizing(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const ruleID = "controller-quorum-sizing"

	count := d.Totals.PartitionCount

	var recommendation string
	switch {
	case count < LowPartitionThreshold:
		recommendation = "3-node controller quorum; combined broker/controller roles acceptable for non-production environments only."
	case count < HighPartitionThreshold:
		recommendation = "3-node dedicated controller quorum."
	default:
		recommendation = "3- or 5-node dedicated controller quorum with independent IOPS."
	}

	return []dump.Finding{{
		RuleID:   ruleID,
		Severity: severityInfo,
		Description: fmt.Sprintf(
			"Total active partitions: %d. Suggested controller quorum sizing (default heuristic, not yet validated against real customer data): %s "+
				"These thresholds are an internal provisional default, not an Apache specification or benchmark — adjust based on your hardware and workload profile.",
			count, recommendation,
		),
		AffectedBrokers: []int{},
	}}, nil
}

// ---------------------------------------------------------------------------
// Rule 10: cluster-id-mismatch
// ---------------------------------------------------------------------------

// ruleClusterIDMismatch emits a BLOCKER when the cluster ID from ZooKeeper
// does not match the cluster ID reported by AdminClient. A mismatch indicates
// the KRaft controllers were formatted with a randomly-generated ID — brokers
// will reject them in Phase 3.
//
// PASS (not BLOCKER) when either ID is empty, because that means the scan
// didn't collect both values yet and a comparison is not meaningful.
func ruleClusterIDMismatch(d *dump.ClusterDump) ([]dump.Finding, []dump.PassedRule) {
	const (
		ruleID  = "cluster-id-mismatch"
		remHint = "Re-format the KRaft controller storage using kafka-storage.sh with the cluster ID pulled from ZooKeeper's /cluster/id znode."
	)

	zkID := d.ZooKeeper.ClusterIDFromZK
	adminID := d.Cluster.ClusterID

	// If either side is empty we can't make a meaningful comparison.
	if zkID == "" || adminID == "" {
		return nil, []dump.PassedRule{{
			RuleID:      ruleID,
			Description: "One or both cluster IDs are empty; comparison skipped (scan may be incomplete).",
		}}
	}

	if zkID != adminID {
		return []dump.Finding{{
			RuleID:   ruleID,
			Severity: severityBlocker,
			Description: fmt.Sprintf(
				"Cluster ID from ZooKeeper (%s) does not match the cluster ID reported by AdminClient (%s). "+
					"This indicates the KRaft controllers were formatted with a randomly-generated ID rather than "+
					"the ID from the existing ZooKeeper cluster. Brokers will reject these controllers.",
				zkID, adminID,
			),
			AffectedBrokers: []int{},
			RemediationHint: remHint,
		}}, nil
	}

	return nil, []dump.PassedRule{{
		RuleID:      ruleID,
		Description: fmt.Sprintf("ZooKeeper and AdminClient cluster IDs match (%s).", zkID),
	}}
}
