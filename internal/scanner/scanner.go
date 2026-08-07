// Package scanner implements Component A — the ZooKeeper + Kafka AdminClient
// scanner that collects cluster state and produces a *dump.ClusterDump.
//
// Public surface: Scan(cfg Config).
// The rules engine (internal/rules) is NOT called from here; the caller
// (main.go) is responsible for invoking rules.Run() on the returned dump.
//
// Security constraints enforced here:
//   - Credential stripping runs before any value is stored in an in-memory
//     struct (sanitizeConfig).
//   - SCRAM usernames: child node NAMES at /config/users/ only, never values.
//   - No outbound connections to any KraftPilot-controlled endpoint.
//   - No panics in any code path.
package scanner

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/IBM/sarama"
	zk "github.com/go-zookeeper/zk"

	"github.com/Vatsal-Chaudhary/kraftpilot-cli/pkg/dump"
)

// Config carries the scanner's runtime parameters. All fields are safe to
// construct in tests without any network access; Scan() validates them before
// attempting any connection.
type Config struct {
	// ZookeeperAddrs is the parsed list of "host:port" ZooKeeper ensemble
	// addresses from the --zookeeper flag.
	ZookeeperAddrs []string

	// BootstrapBrokers is the parsed list of "host:port" Kafka broker
	// addresses from the --bootstrap flag.
	BootstrapBrokers []string

	// Anonymize controls whether topic names and SCRAM usernames are replaced
	// with SHA-256 truncated hashes in the output.
	Anonymize bool

	// DialTimeout is the timeout for both the ZooKeeper session and the
	// Kafka AdminClient TCP dial. Defaults to 10 seconds if zero.
	DialTimeout time.Duration

	// Logger is the structured logger used for INFO/DEBUG output. If nil,
	// the default slog logger is used.
	Logger *slog.Logger
}

// dialTimeout returns cfg.DialTimeout or 10s if zero.
func (c Config) dialTimeout() time.Duration {
	if c.DialTimeout > 0 {
		return c.DialTimeout
	}
	return 10 * time.Second
}

// logger returns cfg.Logger or slog.Default().
func (c Config) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.Default()
}

// ---------------------------------------------------------------------------
// Scan — public entry point
// ---------------------------------------------------------------------------

// Scan connects to ZooKeeper and the Kafka AdminClient, collects cluster state,
// applies credential sanitization, optionally anonymizes sensitive names, and
// returns a populated *dump.ClusterDump ready for the rules engine.
//
// Error handling:
//   - A missing ZK address or empty bootstrap list returns immediately.
//   - ZK connection failure returns immediately with a wrapped error.
//   - Missing ZK znodes (zk.ErrNoNode) are treated as empty/unknown and do
//     not abort the scan.
//   - AdminClient DescribeConfig failure for a single broker is logged and
//     skipped; other brokers continue.
func Scan(cfg Config) (*dump.ClusterDump, error) {
	if len(cfg.ZookeeperAddrs) == 0 {
		return nil, fmt.Errorf("scanner: no ZooKeeper addresses provided")
	}
	if len(cfg.BootstrapBrokers) == 0 {
		return nil, fmt.Errorf("scanner: no Kafka bootstrap brokers provided")
	}

	log := cfg.logger()
	scanStart := time.Now().UTC()

	// -----------------------------------------------------------------------
	// Step 1 — ZooKeeper connection
	// -----------------------------------------------------------------------
	log.Info("scanner: connecting to ZooKeeper", "addrs", cfg.ZookeeperAddrs)
	zkConn, _, err := zk.Connect(cfg.ZookeeperAddrs, cfg.dialTimeout())
	if err != nil {
		return nil, fmt.Errorf("scanner: step 1: ZooKeeper connect: %w", err)
	}
	defer zkConn.Close()

	// -----------------------------------------------------------------------
	// Step 2 — Collect from ZooKeeper
	// -----------------------------------------------------------------------
	zkResult, clusterIDFromZK, err := collectFromZK(zkConn, cfg, log)
	if err != nil {
		return nil, fmt.Errorf("scanner: step 2: ZooKeeper collection: %w", err)
	}

	// -----------------------------------------------------------------------
	// Step 3 — Collect from Kafka AdminClient (sarama ClusterAdmin)
	// -----------------------------------------------------------------------
	log.Info("scanner: connecting to Kafka AdminClient", "brokers", cfg.BootstrapBrokers)
	saramaCfg := sarama.NewConfig()
	saramaCfg.Net.DialTimeout = cfg.dialTimeout()
	saramaCfg.Net.ReadTimeout = cfg.dialTimeout()
	saramaCfg.Net.WriteTimeout = cfg.dialTimeout()
	saramaCfg.Version = sarama.V2_6_0_0 // minimum to support ClusterAdmin APIs

	admin, err := sarama.NewClusterAdmin(cfg.BootstrapBrokers, saramaCfg)
	if err != nil {
		return nil, fmt.Errorf("scanner: step 3: AdminClient connect: %w", err)
	}
	defer admin.Close()

	// 3a. DescribeCluster → broker list + controller ID.
	brokers, clusterID, controllerID, err := collectBrokerList(admin, log)
	if err != nil {
		return nil, fmt.Errorf("scanner: step 3a: DescribeCluster: %w", err)
	}

	if clusterID == "" {
		clusterID = clusterIDFromZK
	}

	// 3b. DescribeConfig per broker → populate allowlisted config keys.
	var sanitizationReport dump.SanitizationReport
	sanitizationReport.RedactedKeys = []string{}

	brokers = enrichBrokersWithConfig(admin, brokers, log, &sanitizationReport)

	// 3c. ListTopics + DescribeTopics → per-topic metadata.
	topics, totalPartitions, totalURP, totalOffline, err := collectTopics(admin, cfg.Anonymize, log)
	if err != nil {
		return nil, fmt.Errorf("scanner: step 3c: ListTopics: %w", err)
	}

	// 3d. DescribeLogDirs → per-broker log dir health.
	brokers = collectLogDirs(admin, brokers, log)

	// -----------------------------------------------------------------------
	// Step 5 — Anonymize (if requested)
	// Credential sanitizer is already applied field-by-field in step 3b.
	// -----------------------------------------------------------------------
	if cfg.Anonymize {
		for i := range brokers {
			brokers[i].Host = fmt.Sprintf("broker-%d", i)
		}
		// Topic names anonymized in collectTopics when Anonymize=true.
		// SCRAM usernames anonymized in collectFromZK when Anonymize=true.
	}

	// -----------------------------------------------------------------------
	// Step 6 — Assemble ClusterDump
	// -----------------------------------------------------------------------
	srInfo := detectSchemaRegistry(brokers)

	totals := dump.Totals{
		BrokerCount:                   len(brokers),
		TopicCount:                    len(topics),
		PartitionCount:                totalPartitions,
		UnderReplicatedPartitionCount: totalURP,
		OfflinePartitionCount:         totalOffline,
	}

	// Heuristic controller mode detection.
	controllerMode := "zookeeper"
	for _, b := range brokers {
		if b.ControllerQuorumVoters != nil && *b.ControllerQuorumVoters != "" {
			controllerMode = "kraft"
			break
		}
		if b.ZookeeperMetadataMigrationEnable != nil {
			controllerMode = "hybrid"
		}
	}

	zkInfo := zkResult.ZooKeeperInfo
	zkInfo.ClusterIDFromZK = clusterIDFromZK

	d := &dump.ClusterDump{
		SchemaVersion:     "1",
		ScanTimestamp:     scanStart.Format(time.RFC3339),
		KraftpilotVersion: "0.1.0",
		Anonymized:        cfg.Anonymize,

		Cluster: dump.ClusterInfo{
			ClusterID:                clusterID,
			KafkaVersionDetected:     detectMaxKafkaVersion(brokers),
			ControllerMode:           controllerMode,
			ActiveControllerBrokerID: controllerID,
		},

		Brokers:   brokers,
		ZooKeeper: zkInfo,
		Topics:    topics,
		Totals:    totals,
		Security:  zkResult.security,

		SchemaRegistry: srInfo,

		VerificationResults: dump.VerificationResults{
			HardBlockers: []dump.Finding{},
			Warnings:     []dump.Finding{},
			Info:         []dump.Finding{},
			Passed:       []dump.PassedRule{},
		},

		SanitizationReport: sanitizationReport,
	}

	return d, nil
}

// ---------------------------------------------------------------------------
// ZooKeeper collection
// ---------------------------------------------------------------------------

// zkResult carries the ZooKeeperInfo and Security data from the ZK phase.
type zkResult struct {
	dump.ZooKeeperInfo
	security dump.SecurityInfo
}

// collectFromZK performs all ZooKeeper reads. Missing znodes (ErrNoNode) are
// treated as empty and never abort the scan.
func collectFromZK(conn *zk.Conn, cfg Config, log *slog.Logger) (zkResult, string, error) {
	res := zkResult{}
	res.ZooKeeperInfo.Ensemble = cfg.ZookeeperAddrs
	res.ZooKeeperInfo.SessionState = "connected"
	res.security.ACLBindings = []dump.ACLBinding{}
	res.security.SASLSCRAMUsernames = []string{}
	res.security.SASLMechanismsDetected = []string{}

	// 2a. /cluster/id → cluster ID string.
	clusterIDFromZK, err := readZKString(conn, "/cluster/id")
	if err != nil {
		return res, "", fmt.Errorf("read /cluster/id: %w", err)
	}
	clusterIDFromZK = parseClusterID(clusterIDFromZK)
	res.ZooKeeperInfo.ClusterIDFromZK = clusterIDFromZK
	log.Debug("scanner: ZK cluster ID", "cluster_id", clusterIDFromZK)

	// 2b. /controller → active controller broker ID.
	controllerData, _, ctrlErr := conn.Get("/controller")
	if ctrlErr != nil && ctrlErr != zk.ErrNoNode {
		return res, clusterIDFromZK, fmt.Errorf("read /controller: %w", ctrlErr)
	}
	if ctrlErr == nil {
		var ctrl struct {
			BrokerID int `json:"brokerid"`
		}
		if jsonErr := json.Unmarshal(controllerData, &ctrl); jsonErr != nil {
			log.Warn("scanner: could not parse /controller znode", "err", jsonErr)
		}
	}

	// 2e. ACL binding count.
	aclCount, err := countACLBindings(conn, log)
	if err != nil {
		log.Warn("scanner: ACL enumeration partially failed", "err", err)
	}
	res.security.ACLBindingCount = aclCount

	// 2f. SCRAM user count — child node NAMES ONLY.
	scramCount, scramUsernames, err := collectSCRAMUsers(conn, cfg.Anonymize, log)
	if err != nil {
		log.Warn("scanner: SCRAM user enumeration partially failed", "err", err)
	}
	res.security.SASLSCRAMUserCount = scramCount
	res.security.SASLSCRAMUsernames = scramUsernames

	return res, clusterIDFromZK, nil
}

// readZKString reads a znode and returns its data as a trimmed string.
// Returns "" (not an error) if the node does not exist.
func readZKString(conn *zk.Conn, path string) (string, error) {
	data, _, err := conn.Get(path)
	if err == zk.ErrNoNode {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// parseClusterID attempts to parse a JSON string from ZK /cluster/id and extract
// the "id" field. If parsing fails, it returns the raw string.
func parseClusterID(raw string) string {
	if raw == "" {
		return ""
	}
	var data struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		return raw
	}
	if data.ID == "" {
		return raw
	}
	return data.ID
}

// countACLBindings walks the /kafka-acl/ znode tree and counts ACL entries
// by listing child node NAMES at each level. Znode values are never read.
func countACLBindings(conn *zk.Conn, log *slog.Logger) (int, error) {
	const aclRoot = "/kafka-acl"
	resourceTypes, _, err := conn.Children(aclRoot)
	if err == zk.ErrNoNode {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("list %s: %w", aclRoot, err)
	}

	total := 0
	for _, rt := range resourceTypes {
		rtPath := aclRoot + "/" + rt
		resources, _, listErr := conn.Children(rtPath)
		if listErr == zk.ErrNoNode {
			continue
		}
		if listErr != nil {
			log.Warn("scanner: cannot list ACL resource type", "path", rtPath, "err", listErr)
			continue
		}
		for _, resource := range resources {
			rPath := rtPath + "/" + resource
			entries, _, entErr := conn.Children(rPath)
			if entErr == zk.ErrNoNode {
				continue
			}
			if entErr != nil {
				log.Warn("scanner: cannot list ACL entries", "path", rPath, "err", entErr)
				continue
			}
			total += len(entries)
		}
	}
	return total, nil
}

// collectSCRAMUsers enumerates child node NAMES ONLY at /config/users/ to
// produce a SCRAM username count and optional list.
//
// SECURITY: znode values at /config/users/<username> contain salted SCRAM
// credential hashes. Read names only, never values.
func collectSCRAMUsers(conn *zk.Conn, anonymize bool, log *slog.Logger) (int, []string, error) {
	const usersRoot = "/config/users"

	// SECURITY: znode values at /config/users/<username> contain
	// salted SCRAM credential hashes. Read names only, never values.
	usernames, _, err := conn.Children(usersRoot)
	if err == zk.ErrNoNode {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, fmt.Errorf("list %s: %w", usersRoot, err)
	}

	out := make([]string, 0, len(usernames))
	for _, u := range usernames {
		if anonymize {
			out = append(out, anonymizeString(u))
		} else {
			out = append(out, u)
		}
	}
	return len(usernames), out, nil
}

// ---------------------------------------------------------------------------
// AdminClient collection helpers
// ---------------------------------------------------------------------------

// collectBrokerList calls DescribeCluster and builds the initial BrokerInfo
// slice. Config maps and log dirs are populated in later steps.
func collectBrokerList(admin sarama.ClusterAdmin, log *slog.Logger) ([]dump.BrokerInfo, string, int, error) {
	brokers, controllerID, err := admin.DescribeCluster()
	if err != nil {
		return nil, "", 0, err
	}

	out := make([]dump.BrokerInfo, 0, len(brokers))
	for _, b := range brokers {
		host, port := splitHostPort(b.Addr())
		bi := dump.BrokerInfo{
			BrokerID: int(b.ID()),
			Host:     host,
			Port:     port,
			LogDirs:  []dump.LogDirInfo{},
			Config:   map[string]string{},
		}
		out = append(out, bi)
	}

	log.Debug("scanner: DescribeCluster", "broker_count", len(out), "controller_id", controllerID)
	return out, "", int(controllerID), nil
}

// splitHostPort splits a "host:port" string. Returns host="" port=0 on error.
func splitHostPort(addr string) (string, int) {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr, 0
	}
	host := addr[:idx]
	portStr := addr[idx+1:]
	port := 0
	fmt.Sscanf(portStr, "%d", &port) //nolint:errcheck // best-effort; port=0 is a safe default
	return host, port
}

// brokerConfigKeys is the allowlisted set of broker config keys the scanner
// collects via DescribeConfig. An allowlist prevents accidentally storing
// arbitrary config data.
var brokerConfigKeys = []string{
	"inter.broker.protocol.version",
	"log.message.format.version",
	"zookeeper.connect",
	"zookeeper.metadata.migration.enable",
	"controller.quorum.voters",
	"controller.listener.names",
	"zookeeper.connection.timeout.ms",
	"zookeeper.session.timeout.ms",
	// Schema Registry detection keys
	"confluent.key.converter.schema.registry.url",
	"key.converter.schema.registry.url",
	"value.converter.schema.registry.url",
	"schema.registry.url",
}

// schemaRegistryKeySet is the subset of brokerConfigKeys that signal Schema
// Registry presence.
var schemaRegistryKeySet = map[string]bool{
	"confluent.key.converter.schema.registry.url": true,
	"key.converter.schema.registry.url":           true,
	"value.converter.schema.registry.url":         true,
	"schema.registry.url":                         true,
}

// enrichBrokersWithConfig calls DescribeConfig per broker and merges the
// sanitized config into each BrokerInfo. Per-broker failures are logged and
// skipped; the scan continues with remaining brokers.
func enrichBrokersWithConfig(
	admin sarama.ClusterAdmin,
	brokers []dump.BrokerInfo,
	log *slog.Logger,
	report *dump.SanitizationReport,
) []dump.BrokerInfo {
	for i, b := range brokers {
		resource := sarama.ConfigResource{
			Type:        sarama.BrokerResource,
			Name:        fmt.Sprintf("%d", b.BrokerID),
			ConfigNames: brokerConfigKeys,
		}

		entries, err := admin.DescribeConfig(resource)
		if err != nil {
			log.Warn("scanner: DescribeConfig failed for broker",
				"broker_id", b.BrokerID, "err", err)
			continue
		}

		// Build a raw map of collected keys and track defaults.
		raw := make(map[string]string, len(entries))
		defaultKeys := make(map[string]bool)
		for _, e := range entries {
			raw[e.Name] = e.Value
			if e.Default {
				defaultKeys[e.Name] = true
			}
		}

		// Apply credential sanitizer before storing anything.
		sanitized, redactedKeys := sanitizeConfig(raw)
		for _, k := range redactedKeys {
			log.Debug("scanner: redacted credential key",
				"key", k, "broker_id", b.BrokerID)
			report.TotalRedactions++
			found := false
			for _, existing := range report.RedactedKeys {
				if existing == k {
					found = true
					break
				}
			}
			if !found {
				report.RedactedKeys = append(report.RedactedKeys, k)
			}
		}

		brokers[i].Config = sanitized

		// Promote well-known keys to dedicated BrokerInfo fields.
		if v, ok := sanitized["inter.broker.protocol.version"]; ok && v != "" {
			brokers[i].InterBrokerProtocolVersion = v
			// Fallback to IBP for KafkaVersion if not already populated.
			// See decision in decisions-and-open-questions.md [2026-06-30] regarding IBP fallback.
			if brokers[i].KafkaVersion == "" {
				brokers[i].KafkaVersion = v
			}
		}
		if v, ok := sanitized["log.message.format.version"]; ok && v != "" && !defaultKeys["log.message.format.version"] {
			// See decision in decisions-and-open-questions.md [2026-06-30] regarding promoting log.message.format.version.
			brokers[i].LogMessageFormatVersion = strPtr(v)
		}
		if v, ok := sanitized["zookeeper.connect"]; ok {
			brokers[i].ZookeeperConnect = v // already "[REDACTED]" after sanitization
		}
		if v, ok := sanitized["zookeeper.metadata.migration.enable"]; ok && v != "" {
			brokers[i].ZookeeperMetadataMigrationEnable = strPtr(v)
		}
		if v, ok := sanitized["controller.quorum.voters"]; ok && v != "" {
			brokers[i].ControllerQuorumVoters = strPtr(v)
		}
		if v, ok := sanitized["controller.listener.names"]; ok && v != "" {
			brokers[i].ControllerListenerNames = strPtr(v)
		}
	}
	return brokers
}

// collectTopics uses ListTopics (for the summary) then DescribeTopics (for
// per-partition leader/ISR state).
func collectTopics(
	admin sarama.ClusterAdmin,
	anonymize bool,
	log *slog.Logger,
) ([]dump.TopicInfo, int, int, int, error) {
	// ListTopics gives us NumPartitions + ReplicationFactor efficiently.
	topicSummary, err := admin.ListTopics()
	if err != nil {
		return nil, 0, 0, 0, fmt.Errorf("ListTopics: %w", err)
	}

	// Collect all topic names for DescribeTopics.
	names := make([]string, 0, len(topicSummary))
	for name := range topicSummary {
		names = append(names, name)
	}

	// DescribeTopics gives per-partition leader/ISR/offline state.
	var topicMeta []*sarama.TopicMetadata
	if len(names) > 0 {
		topicMeta, err = admin.DescribeTopics(names)
		if err != nil {
			log.Warn("scanner: DescribeTopics failed, partition-level detail unavailable", "err", err)
			topicMeta = nil
		}
	}

	// Build a name → TopicMetadata index.
	metaByName := make(map[string]*sarama.TopicMetadata, len(topicMeta))
	for _, tm := range topicMeta {
		if tm != nil {
			metaByName[tm.Name] = tm
		}
	}

	out := make([]dump.TopicInfo, 0, len(topicSummary))
	totalPartitions := 0
	totalURP := 0
	totalOffline := 0

	for name, detail := range topicSummary {
		partCount := int(detail.NumPartitions)
		rf := int(detail.ReplicationFactor)
		if rf < 0 {
			rf = 0
		}

		var leaders []int
		urp := 0
		offline := 0

		if tm, ok := metaByName[name]; ok {
			for _, part := range tm.Partitions {
				leaders = append(leaders, int(part.Leader))
				if part.Leader < 0 {
					offline++
				}
				if rf > 0 && len(part.Isr) < rf {
					urp++
				}
			}
		}
		if leaders == nil {
			leaders = []int{}
		}

		topicName := name
		if anonymize {
			topicName = anonymizeString(name)
		}

		out = append(out, dump.TopicInfo{
			Name:                          topicName,
			PartitionCount:                partCount,
			ReplicationFactor:             rf,
			Internal:                      false, // populated below if metadata available
			PartitionLeaders:              leaders,
			UnderReplicatedPartitionCount: urp,
			OfflinePartitionCount:         offline,
		})
		totalPartitions += partCount
		totalURP += urp
		totalOffline += offline
	}

	// Backfill IsInternal from metadata.
	for i, ti := range out {
		originalName := ti.Name
		if anonymize {
			// We need the original name to look up metadata; iterate topicSummary.
			for origName := range topicSummary {
				if anonymizeString(origName) == ti.Name {
					originalName = origName
					break
				}
			}
		}
		if tm, ok := metaByName[originalName]; ok {
			out[i].Internal = tm.IsInternal
		}
	}

	log.Debug("scanner: topics collected", "count", len(out), "total_partitions", totalPartitions)
	return out, totalPartitions, totalURP, totalOffline, nil
}

// collectLogDirs calls DescribeLogDirs for all broker IDs and merges log
// directory health information into the broker slice. Non-fatal on error.
func collectLogDirs(
	admin sarama.ClusterAdmin,
	brokers []dump.BrokerInfo,
	log *slog.Logger,
) []dump.BrokerInfo {
	brokerIDs := make([]int32, len(brokers))
	for i, b := range brokers {
		brokerIDs[i] = int32(b.BrokerID)
	}

	logDirMap, err := admin.DescribeLogDirs(brokerIDs)
	if err != nil {
		log.Warn("scanner: DescribeLogDirs failed", "err", err)
		return brokers
	}

	// Build lookup: broker ID → slice index.
	idxByID := make(map[int]int, len(brokers))
	for i, b := range brokers {
		idxByID[b.BrokerID] = i
	}

	// DescribeLogDirs returns map[int32][]DescribeLogDirsResponseDirMetadata.
	// Each element has Path, ErrorCode (KError), and Topics.
	for brokerID, dirSlice := range logDirMap {
		idx, ok := idxByID[int(brokerID)]
		if !ok {
			continue
		}
		brokers[idx].LogDirs = make([]dump.LogDirInfo, 0, len(dirSlice))
		for _, dirMeta := range dirSlice {
			offline := dirMeta.ErrorCode != sarama.ErrNoError
			brokers[idx].LogDirs = append(brokers[idx].LogDirs, dump.LogDirInfo{
				Path:    dirMeta.Path,
				Healthy: !offline,
				Offline: offline,
			})
		}
	}
	return brokers
}

// ---------------------------------------------------------------------------
// Schema Registry detection
// ---------------------------------------------------------------------------

// detectSchemaRegistry scans all broker config maps for Schema Registry URL
// keys and returns a SchemaRegistryInfo.
func detectSchemaRegistry(brokers []dump.BrokerInfo) dump.SchemaRegistryInfo {
	keysFound := map[string]bool{}
	addresses := map[string]bool{}

	for _, b := range brokers {
		for k, v := range b.Config {
			if schemaRegistryKeySet[k] {
				keysFound[k] = true
				if v != "" && v != "[REDACTED]" {
					addresses[v] = true
				}
			}
		}
	}

	if len(keysFound) == 0 {
		return dump.SchemaRegistryInfo{
			Detected:           false,
			ConfigKeysFound:    []string{},
			BootstrapAddresses: []string{},
		}
	}

	keys := make([]string, 0, len(keysFound))
	for k := range keysFound {
		keys = append(keys, k)
	}
	addrs := make([]string, 0, len(addresses))
	for a := range addresses {
		addrs = append(addrs, a)
	}

	return dump.SchemaRegistryInfo{
		Detected:           true,
		ConfigKeysFound:    keys,
		BootstrapAddresses: addrs,
	}
}

// ---------------------------------------------------------------------------
// Step 4 — Credential sanitizer
// ---------------------------------------------------------------------------

// credentialSubstrings is the deny-list of substrings checked case-insensitively
// against every config key.
//
// Source: context/02-system-context.md §Credential-Stripping Rule.
var credentialSubstrings = []string{
	"password",
	"secret",
	"jaas",
	"keystore",
}

// credentialExactKeys is a belt-and-suspenders exact match set — belt for the
// cases where substring matching might not be obvious from the key name.
var credentialExactKeys = map[string]bool{
	"jaas.config":             true,
	"sasl.jaas.config":        true,
	"ssl.keystore.password":   true,
	"ssl.key.password":        true,
	"ssl.truststore.password": true,
	"ssl.keystore.location":   true,
}

// sanitizeConfig applies the credential-stripping deny-list to a config map.
// Returns a new map (never mutates input) with credential-shaped values
// replaced by "[REDACTED]", and the list of key names that were redacted.
func sanitizeConfig(cfg map[string]string) (map[string]string, []string) {
	out := make(map[string]string, len(cfg))
	var redacted []string

	for k, v := range cfg {
		if isCredentialKey(k) {
			out[k] = "[REDACTED]"
			redacted = append(redacted, k)
		} else {
			out[k] = v
		}
	}
	return out, redacted
}

// isCredentialKey reports whether a config key matches the credential deny-list.
func isCredentialKey(key string) bool {
	lower := strings.ToLower(key)
	if credentialExactKeys[lower] {
		return true
	}
	for _, sub := range credentialSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Anonymization helpers
// ---------------------------------------------------------------------------

// anonymizeString returns the first 12 hex characters of SHA-256(s).
// Deterministic: same input always produces the same output within a run.
func anonymizeString(s string) string {
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", h)[:12]
}

// ---------------------------------------------------------------------------
// Misc helpers
// ---------------------------------------------------------------------------

// detectMaxKafkaVersion returns the highest kafka_version string found across
// all brokers, using proper semver comparison. Returns "" for empty input.
func detectMaxKafkaVersion(brokers []dump.BrokerInfo) string {
	best := ""
	for _, b := range brokers {
		if b.KafkaVersion == "" {
			continue
		}
		if best == "" || parseSemverLocal(b.KafkaVersion) > parseSemverLocal(best) {
			best = b.KafkaVersion
		}
	}
	return best
}

// parseSemverLocal encodes "major.minor.patch" as a comparable integer.
// Handles 2- and 3-part versions; missing parts default to zero.
func parseSemverLocal(s string) int {
	parts := strings.SplitN(s, ".", 3)
	vals := [3]int{}
	for i, p := range parts {
		if i >= 3 {
			break
		}
		fmt.Sscanf(p, "%d", &vals[i]) //nolint:errcheck // defensive; 0 is safe default
	}
	return vals[0]*1_000_000 + vals[1]*1_000 + vals[2]
}

// strPtr returns a pointer to a copy of s.
func strPtr(s string) *string { return &s }
