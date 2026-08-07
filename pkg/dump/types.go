// Package dump defines the Go struct schema for cluster_dump.json — the data
// contract between Component A (the CLI scanner) and Component C (the rules
// engine). This file contains pure type definitions only; no logic lives here.
//
// Schema version: "1"
//
// Every field that might contain a credential-shaped value must be sanitized
// by the credential sanitizer (internal/sanitize) before being placed in any
// of these structs. These types represent the already-sanitized, ready-to-
// serialize state of the cluster dump.
package dump

// ClusterDump is the root document written to cluster_dump.json.gz.
// It is the single input to the Component C rules engine.
//
// Schema invariants:
//   - SchemaVersion must be "1" for this release.
//   - VerificationResults is always present, even when empty (never nil).
//   - No field in Brokers[].Config may contain an unredacted credential value.
type ClusterDump struct {
	// SchemaVersion allows future parsers to detect stale or incompatible dumps.
	// Must be "1" for this version of the CLI.
	SchemaVersion string `json:"schema_version"`

	// ScanTimestamp is the RFC3339 UTC time at which the scan started.
	ScanTimestamp string `json:"scan_timestamp"`

	// KraftpilotVersion is the semver string of the CLI binary that produced
	// this dump (e.g. "0.1.0").
	KraftpilotVersion string `json:"kraftpilot_version"`

	// Anonymized is true when the scan was run with --anonymize. When true,
	// topic names, SCRAM usernames, broker hostnames, and ACL principals have
	// been replaced with SHA-256 truncated hashes.
	Anonymized bool `json:"anonymized"`

	// Cluster holds the cluster-wide identity and mode fields.
	Cluster ClusterInfo `json:"cluster"`

	// Brokers is the per-broker inventory. Rules engine reads kafka_version,
	// inter_broker_protocol_version, log_dirs, and the config sub-map.
	Brokers []BrokerInfo `json:"brokers"`

	// ZooKeeper holds data collected via the ZK client connection.
	ZooKeeper ZooKeeperInfo `json:"zookeeper"`

	// Topics is the per-topic inventory used by sizing heuristics.
	Topics []TopicInfo `json:"topics"`

	// Totals is the cluster-wide aggregate counts derived from Brokers and Topics.
	// Component C reads totals.partition_count for the controller-quorum-sizing rule.
	Totals Totals `json:"totals"`

	// Security holds ACL and SCRAM state. Component C reads acl_binding_count
	// and sasl_scram_user_count for snapshot and mismatch rules.
	Security SecurityInfo `json:"security"`

	// SchemaRegistry holds detected Schema Registry dependency information.
	// Component C reads schema_registry.detected and bootstrap_addresses for
	// the schema-registry-bootstrap-check rule.
	SchemaRegistry SchemaRegistryInfo `json:"schema_registry"`

	// VerificationResults is populated by Component C after running all rules
	// against this dump. Always present, never nil; empty slices when no
	// findings exist.
	VerificationResults VerificationResults `json:"verification_results"`

	// SanitizationReport records which config keys were stripped by the
	// credential sanitizer and how many occurrences were replaced, allowing
	// the user to verify that the sanitizer ran.
	SanitizationReport SanitizationReport `json:"sanitization_report"`
}

// ClusterInfo holds cluster-level identity fields shared across all brokers.
// Component C reads cluster_id and controller_mode.
type ClusterInfo struct {
	// ClusterID is the unique cluster identifier, sourced from the AdminClient.
	// Must equal ZooKeeper.ClusterIDFromZK; a mismatch triggers the
	// cluster-id-mismatch BLOCKER rule.
	ClusterID string `json:"cluster_id"`

	// KafkaVersionDetected is the highest Kafka version string detected across
	// all brokers (e.g. "3.7.1"). Informational only at the cluster level;
	// per-broker versions are the authoritative input for version-floor.
	KafkaVersionDetected string `json:"kafka_version_detected"`

	// ControllerMode is the operational mode of the cluster.
	// One of: "zookeeper", "kraft", "hybrid".
	ControllerMode string `json:"controller_mode"`

	// ActiveControllerBrokerID is the broker ID of the current active
	// controller, as reported by the AdminClient.
	ActiveControllerBrokerID int `json:"active_controller_broker_id"`
}

// BrokerInfo holds per-broker inventory. Component C rules read:
//   - KafkaVersion        (version-floor, jbod-failure severity threshold)
//   - InterBrokerProtocolVersion (ibp-mismatch)
//   - LogDirs             (jbod-failure)
//   - LogMessageFormatVersion (log-message-format-version-present)
//   - Config              (zk-timeout-configs-flagged keys)
type BrokerInfo struct {
	// BrokerID is the unique integer identifier assigned to this broker.
	BrokerID int `json:"broker_id"`

	// Host is the broker's advertised hostname. Replaced with "broker-<N>"
	// when --anonymize is set.
	Host string `json:"host"`

	// Port is the broker's advertised listener port.
	Port int `json:"port"`

	// Rack is the broker's rack.id value, if configured. Null when absent.
	Rack *string `json:"rack,omitempty"`

	// KafkaVersion is the full version string reported by this broker
	// (e.g. "3.7.1"). Parsed with semver for all version comparisons in
	// Component C — never compared as a plain string.
	KafkaVersion string `json:"kafka_version"`

	// InterBrokerProtocolVersion is the value of inter.broker.protocol.version
	// for this broker. Component C checks that all brokers agree and that the
	// value is ≥ "3.6".
	InterBrokerProtocolVersion string `json:"inter_broker_protocol_version"`

	// LogMessageFormatVersion is the value of log.message.format.version, or
	// null if the key is absent. Component C emits a WARNING when any broker
	// has a non-null, non-redacted value here.
	LogMessageFormatVersion *string `json:"log_message_format_version,omitempty"`

	// ZookeeperConnect is the broker's zookeeper.connect value. Always
	// "[REDACTED]" in the output — the key is included for completeness; the
	// value is credential-adjacent and stripped unconditionally.
	ZookeeperConnect string `json:"zookeeper_connect,omitempty"`

	// ZookeeperMetadataMigrationEnable is the value of
	// zookeeper.metadata.migration.enable for this broker, if set.
	ZookeeperMetadataMigrationEnable *string `json:"zookeeper_metadata_migration_enable,omitempty"`

	// ControllerQuorumVoters is the value of controller.quorum.voters, if set.
	// Relevant when the cluster is already in hybrid/KRaft mode.
	ControllerQuorumVoters *string `json:"controller_quorum_voters,omitempty"`

	// ControllerListenerNames is the value of controller.listener.names, if set.
	ControllerListenerNames *string `json:"controller_listener_names,omitempty"`

	// LogDirs is the per-broker list of log directories with health status.
	// Component C evaluates offline dirs for the jbod-failure rule.
	LogDirs []LogDirInfo `json:"log_dirs"`

	// Config is a map of raw broker config key→value pairs after credential
	// stripping. Only keys relevant to the rules engine are collected; all
	// values matching credential-shaped keys are replaced with "[REDACTED]".
	// Component C reads: "zookeeper.connection.timeout.ms",
	// "zookeeper.session.timeout.ms" (zk-timeout-configs-flagged rule).
	Config map[string]string `json:"config"`
}

// LogDirInfo describes a single log directory on a broker.
// Component C reads Offline to evaluate the jbod-failure rule.
type LogDirInfo struct {
	// Path is the filesystem path of this log directory.
	Path string `json:"path"`

	// Healthy is true when the broker reported this directory as fully online
	// and serving I/O.
	Healthy bool `json:"healthy"`

	// Offline is true when the broker reported this directory as offline.
	// Any broker with at least one offline directory triggers jbod-failure.
	Offline bool `json:"offline"`
}

// ZooKeeperInfo holds data collected via the ZooKeeper client.
// Component C reads ClusterIDFromZK for the cluster-id-mismatch rule.
type ZooKeeperInfo struct {
	// Ensemble is the list of "host:port" addresses in the ZK ensemble,
	// as parsed from --zookeeper.
	Ensemble []string `json:"ensemble"`

	// SessionState is the ZK client session state at the end of the scan.
	// One of: "connected", "disconnected", "expired".
	SessionState string `json:"session_state"`

	// ZKVersion is the ZooKeeper server version string, if detectable via
	// the four-letter-word command. Null when not available.
	ZKVersion *string `json:"zk_version,omitempty"`

	// ClusterIDFromZK is the cluster ID read from the /cluster/id znode.
	// Must equal ClusterInfo.ClusterID; a mismatch is a BLOCKER.
	ClusterIDFromZK string `json:"cluster_id_from_zk"`
}

// TopicInfo holds per-topic inventory used by the sizing heuristic rules.
type TopicInfo struct {
	// Name is the topic name, or its SHA-256[:12] hex hash when --anonymize
	// is set.
	Name string `json:"name"`

	// PartitionCount is the total number of partitions for this topic.
	PartitionCount int `json:"partition_count"`

	// ReplicationFactor is the replication factor configured for this topic.
	ReplicationFactor int `json:"replication_factor"`

	// Internal is true for internal Kafka topics (e.g. __consumer_offsets).
	Internal bool `json:"internal"`

	// PartitionLeaders is the list of broker IDs that are the current leader
	// for each partition, ordered by partition index.
	PartitionLeaders []int `json:"partition_leaders"`

	// UnderReplicatedPartitionCount is the number of partitions in this topic
	// with fewer in-sync replicas than the replication factor.
	UnderReplicatedPartitionCount int `json:"under_replicated_partition_count"`

	// OfflinePartitionCount is the number of partitions in this topic that
	// have no available leader.
	OfflinePartitionCount int `json:"offline_partition_count"`
}

// Totals holds cluster-wide aggregate counts derived from Brokers and Topics.
// Component C reads PartitionCount for the controller-quorum-sizing rule.
type Totals struct {
	// BrokerCount is the total number of brokers in the cluster.
	BrokerCount int `json:"broker_count"`

	// TopicCount is the total number of topics (including internal).
	TopicCount int `json:"topic_count"`

	// PartitionCount is the total number of partitions across all topics.
	// Used by the controller-quorum-sizing sizing heuristic.
	PartitionCount int `json:"partition_count"`

	// UnderReplicatedPartitionCount is the cluster-wide sum of under-replicated
	// partitions.
	UnderReplicatedPartitionCount int `json:"under_replicated_partition_count"`

	// OfflinePartitionCount is the cluster-wide sum of offline partitions.
	OfflinePartitionCount int `json:"offline_partition_count"`
}

// SecurityInfo holds ACL and SASL/SCRAM state.
// Component C reads ACLBindingCount and SASLSCRAMUserCount for the
// acl-count-snapshot / scram-user-count-snapshot rules, and their mismatch
// counterparts run post-Phase-3.
type SecurityInfo struct {
	// ACLBindingCount is the total number of ACL bindings found in ZooKeeper.
	// Component C snapshots this count pre-migration and compares it post-
	// Phase-3 using the acl-count-mismatch BLOCKER rule.
	ACLBindingCount int `json:"acl_binding_count"`

	// ACLBindings is the slice of individual ACL entries. Principals and
	// resource names are anonymized when --anonymize is set.
	ACLBindings []ACLBinding `json:"acl_bindings"`

	// SASLSCRAMUserCount is the total number of usernames found under
	// /config/users/ in ZooKeeper. Only child node names are enumerated —
	// znode values (which contain credential hashes) are never read.
	// Component C snapshots this count and verifies it post-Phase-3.
	SASLSCRAMUserCount int `json:"sasl_scram_user_count"`

	// SASLSCRAMUsernames is the list of SCRAM usernames (or their hashes when
	// --anonymize is set). Populated from ZK /config/users/ child names only.
	// Znode values are never read or stored.
	SASLSCRAMUsernames []string `json:"sasl_scram_usernames"`

	// SASLMechanismsDetected is the list of SASL mechanisms detected from
	// broker configs (e.g. ["SCRAM-SHA-256", "SCRAM-SHA-512"]).
	SASLMechanismsDetected []string `json:"sasl_mechanisms_detected"`

	// AuthorizerClassName is the value of authorizer.class.name from broker
	// configs, if set. Null when absent.
	AuthorizerClassName *string `json:"authorizer_class_name,omitempty"`
}

// ACLBinding is a single ACL entry from the ZooKeeper ACL tree.
// Principals and resource names are anonymized when --anonymize is set.
type ACLBinding struct {
	// Principal is the Kafka principal (e.g. "User:alice"). The username
	// portion is hashed when --anonymize is set.
	Principal string `json:"principal"`

	// ResourceType is the Kafka resource type (e.g. "Topic", "Group").
	ResourceType string `json:"resource_type"`

	// ResourceName is the name of the resource. Topic names are hashed when
	// --anonymize is set.
	ResourceName string `json:"resource_name"`

	// Operation is the Kafka operation (e.g. "Read", "Write", "Describe").
	Operation string `json:"operation"`

	// PermissionType is either "Allow" or "Deny".
	PermissionType string `json:"permission_type"`
}

// SchemaRegistryInfo holds detected Schema Registry dependency information.
// Component C evaluates the schema-registry-bootstrap-check WARNING rule
// using Detected and BootstrapAddresses.
type SchemaRegistryInfo struct {
	// Detected is true when Schema Registry config keys were found in any
	// broker's configuration.
	Detected bool `json:"detected"`

	// ConfigKeysFound is the list of Schema Registry-related config keys found
	// across all broker configs (e.g. "confluent.schema.registry.url").
	// Values are stripped by the credential sanitizer before storage.
	ConfigKeysFound []string `json:"config_keys_found"`

	// BootstrapAddresses is the list of broker bootstrap addresses configured
	// for Schema Registry, extracted from the detected config values.
	// Component C checks whether any address is a single-broker reference
	// rather than the full broker list.
	BootstrapAddresses []string `json:"bootstrap_addresses"`
}

// VerificationResults holds the output of Component C's rules engine.
// Always present in the output; empty slices are used instead of null.
type VerificationResults struct {
	// HardBlockers are BLOCKER-severity findings that must be resolved before
	// attempting Phase 2 controller quorum setup.
	HardBlockers []Finding `json:"hard_blockers"`

	// Warnings are WARNING-severity findings that will cause failures at
	// specific migration phases if unaddressed.
	Warnings []Finding `json:"warnings"`

	// Info are informational findings that provide context or pre-migration
	// snapshots (e.g. ACL count, SCRAM user count, sizing recommendations).
	Info []Finding `json:"info"`

	// Passed lists rules that were evaluated and produced no findings.
	Passed []PassedRule `json:"passed"`
}

// Finding is a single rule evaluation result with a severity of BLOCKER,
// WARNING, or INFO.
type Finding struct {
	// RuleID is the stable identifier for the rule that produced this finding
	// (e.g. "version-floor", "ibp-mismatch").
	RuleID string `json:"rule_id"`

	// Severity is one of "BLOCKER", "WARNING", or "INFO".
	Severity string `json:"severity"`

	// Description is a human-readable, present-tense description of the
	// specific finding (e.g. "Broker 3 is running Kafka 3.5.2, below the
	// minimum supported version 3.6.0").
	Description string `json:"description"`

	// AffectedBrokers is the list of broker IDs implicated by this finding.
	// Empty when the finding is cluster-wide or broker-agnostic.
	AffectedBrokers []int `json:"affected_brokers"`

	// RemediationHint is a one-sentence action for the operator. Present for
	// BLOCKER and WARNING; omitted for INFO findings.
	RemediationHint string `json:"remediation_hint,omitempty"`
}

// PassedRule records a rule that was evaluated and produced no findings.
type PassedRule struct {
	// RuleID is the stable identifier for the rule.
	RuleID string `json:"rule_id"`

	// Description is a brief confirmation message (e.g. "All brokers are
	// running Kafka ≥ 3.6.0").
	Description string `json:"description"`
}

// SanitizationReport records the output of the credential sanitizer so the
// user can verify that stripping occurred and see which keys were affected.
// This field is purely informational and does not affect rules evaluation.
type SanitizationReport struct {
	// RedactedKeys is the list of unique config key names that were stripped.
	// Key names are safe to log; values are never recorded here.
	RedactedKeys []string `json:"redacted_keys"`

	// TotalRedactions is the total number of individual key-value pairs that
	// were replaced with "[REDACTED]" across all brokers and config sources.
	TotalRedactions int `json:"total_redactions"`
}
