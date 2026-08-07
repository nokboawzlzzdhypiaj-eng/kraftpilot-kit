package scanner

import (
	"strings"
	"testing"

	"github.com/Vatsal-Chaudhary/kraftpilot-cli/pkg/dump"
)

// ---------------------------------------------------------------------------
// sanitizeConfig — table-driven unit tests
// ---------------------------------------------------------------------------

func TestSanitizeConfig(t *testing.T) {
	cases := []struct {
		name          string
		input         map[string]string
		wantRedacted  map[string]string // keys that must have "[REDACTED]" value
		wantPassThru  map[string]string // keys that must retain their original value
		wantRedactIDs []string          // key names that must appear in the redacted list
	}{
		{
			name:          "exact match — password",
			input:         map[string]string{"password": "s3cr3t"},
			wantRedacted:  map[string]string{"password": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"password"},
		},
		{
			name:          "exact match — sasl.jaas.config",
			input:         map[string]string{"sasl.jaas.config": "org.apache.kafka.LoginModule required;"},
			wantRedacted:  map[string]string{"sasl.jaas.config": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"sasl.jaas.config"},
		},
		{
			name:          "exact match — ssl.keystore.password",
			input:         map[string]string{"ssl.keystore.password": "keypass"},
			wantRedacted:  map[string]string{"ssl.keystore.password": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"ssl.keystore.password"},
		},
		{
			name:          "exact match — ssl.keystore.location",
			input:         map[string]string{"ssl.keystore.location": "/etc/kafka/keystore.jks"},
			wantRedacted:  map[string]string{"ssl.keystore.location": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"ssl.keystore.location"},
		},
		{
			name:          "substring password — ssl.key.password",
			input:         map[string]string{"ssl.key.password": "mypwd"},
			wantRedacted:  map[string]string{"ssl.key.password": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"ssl.key.password"},
		},
		{
			name:          "substring password — ssl.truststore.password",
			input:         map[string]string{"ssl.truststore.password": "tspwd"},
			wantRedacted:  map[string]string{"ssl.truststore.password": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"ssl.truststore.password"},
		},
		{
			name:          "substring secret — client.secret",
			input:         map[string]string{"client.secret": "abc123"},
			wantRedacted:  map[string]string{"client.secret": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"client.secret"},
		},
		{
			name:          "substring jaas in longer key",
			input:         map[string]string{"listener.name.external.plain.sasl.jaas.config": "LoginModule required;"},
			wantRedacted:  map[string]string{"listener.name.external.plain.sasl.jaas.config": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"listener.name.external.plain.sasl.jaas.config"},
		},
		{
			name:          "substring keystore — ssl.keystore.type",
			input:         map[string]string{"ssl.keystore.type": "JKS"},
			wantRedacted:  map[string]string{"ssl.keystore.type": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"ssl.keystore.type"},
		},
		{
			name:          "case-insensitive — SSL.Keystore.Password",
			input:         map[string]string{"SSL.Keystore.Password": "UPPER"},
			wantRedacted:  map[string]string{"SSL.Keystore.Password": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"SSL.Keystore.Password"},
		},
		{
			name:          "case-insensitive — PASSWORD uppercase",
			input:         map[string]string{"MY.PASSWORD.KEY": "value"},
			wantRedacted:  map[string]string{"MY.PASSWORD.KEY": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"MY.PASSWORD.KEY"},
		},
		{
			name:         "non-credential key passes through unchanged",
			input:        map[string]string{"bootstrap.servers": "broker1:9092"},
			wantRedacted: map[string]string{},
			wantPassThru: map[string]string{"bootstrap.servers": "broker1:9092"},
		},
		{
			name:         "empty config map → empty output",
			input:        map[string]string{},
			wantRedacted: map[string]string{},
			wantPassThru: map[string]string{},
		},
		{
			name: "mixed credential and non-credential keys",
			input: map[string]string{
				"inter.broker.protocol.version": "3.7",
				"sasl.jaas.config":              "LoginModule required;",
				"bootstrap.servers":             "b1:9092",
				"ssl.truststore.password":       "trustpass",
			},
			wantRedacted: map[string]string{
				"sasl.jaas.config":        "[REDACTED]",
				"ssl.truststore.password": "[REDACTED]",
			},
			wantPassThru: map[string]string{
				"inter.broker.protocol.version": "3.7",
				"bootstrap.servers":             "b1:9092",
			},
			wantRedactIDs: []string{"sasl.jaas.config", "ssl.truststore.password"},
		},
		{
			name:          "key retained after redaction (key present, value=[REDACTED])",
			input:         map[string]string{"ssl.keystore.password": "any"},
			wantRedacted:  map[string]string{"ssl.keystore.password": "[REDACTED]"},
			wantPassThru:  map[string]string{},
			wantRedactIDs: []string{"ssl.keystore.password"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got, redactedKeys := sanitizeConfig(tc.input)

			// Credential keys must be present with "[REDACTED]".
			for k, wantVal := range tc.wantRedacted {
				gotVal, exists := got[k]
				if !exists {
					t.Errorf("key %q was dropped; must be retained with value [REDACTED]", k)
					continue
				}
				if gotVal != wantVal {
					t.Errorf("key %q: got value %q, want %q", k, gotVal, wantVal)
				}
			}

			// Non-credential keys must retain original values.
			for k, wantVal := range tc.wantPassThru {
				gotVal, exists := got[k]
				if !exists {
					t.Errorf("non-credential key %q was dropped; must pass through", k)
					continue
				}
				if gotVal != wantVal {
					t.Errorf("non-credential key %q: got %q, want %q", k, gotVal, wantVal)
				}
			}

			// Redacted key names must appear in the returned list.
			for _, wantID := range tc.wantRedactIDs {
				found := false
				for _, rk := range redactedKeys {
					if rk == wantID {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("key %q should appear in redacted list, got %v", wantID, redactedKeys)
				}
			}

			// Total key count must not change (keys are never dropped).
			if len(got) != len(tc.input) {
				t.Errorf("output has %d keys, input had %d; keys must not be dropped",
					len(got), len(tc.input))
			}
		})
	}
}

// TestSanitizeConfigDoesNotMutateInput confirms the function never mutates
// the caller's map.
func TestSanitizeConfigDoesNotMutateInput(t *testing.T) {
	orig := map[string]string{
		"sasl.jaas.config":  "secret-value",
		"bootstrap.servers": "b1:9092",
	}
	wantOrig := map[string]string{
		"sasl.jaas.config":  "secret-value",
		"bootstrap.servers": "b1:9092",
	}

	sanitizeConfig(orig)

	for k, wantV := range wantOrig {
		if orig[k] != wantV {
			t.Errorf("sanitizeConfig mutated input: key %q changed from %q to %q",
				k, wantV, orig[k])
		}
	}
}

// ---------------------------------------------------------------------------
// isCredentialKey — unit tests for the deny-list logic in isolation
// ---------------------------------------------------------------------------

func TestIsCredentialKey(t *testing.T) {
	cases := []struct {
		key  string
		want bool
	}{
		// Exact matches via substring "password"
		{"password", true},
		{"ssl.keystore.password", true},
		{"ssl.truststore.password", true},
		{"ssl.key.password", true},
		// Substring "keystore"
		{"ssl.keystore.location", true},
		{"ssl.keystore.type", true},
		// Substring "jaas"
		{"sasl.jaas.config", true},
		{"jaas.config", true},
		// Substring "secret"
		{"client.secret", true},
		{"oauth.secret.key", true},
		// Case-insensitive
		{"PASSWORD", true},
		{"SSL.KEYSTORE.PASSWORD", true},
		{"SASL.JAAS.CONFIG", true},
		{"SSL.Keystore.Password", true},
		{"My.Secret.Value", true},
		// Non-credential keys
		{"bootstrap.servers", false},
		{"inter.broker.protocol.version", false},
		{"zookeeper.connect", false},
		{"log.message.format.version", false},
		{"controller.quorum.voters", false},
		{"zookeeper.connection.timeout.ms", false},
		{"zookeeper.session.timeout.ms", false},
		{"", false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.key, func(t *testing.T) {
			got := isCredentialKey(tc.key)
			if got != tc.want {
				t.Errorf("isCredentialKey(%q) = %v, want %v", tc.key, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// anonymizeString — unit tests
// ---------------------------------------------------------------------------

func TestAnonymizeString(t *testing.T) {
	t.Run("deterministic: same input produces same output", func(t *testing.T) {
		a := anonymizeString("orders")
		b := anonymizeString("orders")
		if a != b {
			t.Errorf("anonymizeString is not deterministic: %q != %q", a, b)
		}
	})

	t.Run("different inputs produce different hashes", func(t *testing.T) {
		a := anonymizeString("orders")
		b := anonymizeString("payments")
		if a == b {
			t.Errorf("different inputs produced the same hash: %q", a)
		}
	})

	t.Run("output is exactly 12 hex characters", func(t *testing.T) {
		h := anonymizeString("any-topic-name")
		if len(h) != 12 {
			t.Errorf("expected 12-char hex, got %d chars: %q", len(h), h)
		}
		for _, c := range h {
			if !isHexRune(c) {
				t.Errorf("non-hex character %q in output %q", c, h)
			}
		}
	})

	t.Run("empty string does not panic and returns 12 chars", func(t *testing.T) {
		h := anonymizeString("")
		if len(h) != 12 {
			t.Errorf("expected 12-char hex for empty input, got %q", h)
		}
	})

	t.Run("long input produces same length output", func(t *testing.T) {
		h := anonymizeString(strings.Repeat("a", 500))
		if len(h) != 12 {
			t.Errorf("expected 12-char hex, got %d chars", len(h))
		}
	})

	t.Run("different topic names never collide (spot-check)", func(t *testing.T) {
		topics := []string{"orders", "payments", "__consumer_offsets", "inventory", "shipments"}
		seen := make(map[string]string)
		for _, topic := range topics {
			h := anonymizeString(topic)
			if prev, exists := seen[h]; exists {
				t.Errorf("hash collision: %q and %q both hash to %q", prev, topic, h)
			}
			seen[h] = topic
		}
	})
}

func isHexRune(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

// ---------------------------------------------------------------------------
// Scan() — error path unit tests (no network required)
// ---------------------------------------------------------------------------

func TestScanErrorPaths(t *testing.T) {
	cases := []struct {
		name         string
		cfg          Config
		wantErrContains string
	}{
		{
			name:            "nil ZK addrs → error before any connection",
			cfg:             Config{ZookeeperAddrs: nil, BootstrapBrokers: []string{"localhost:9092"}},
			wantErrContains: "ZooKeeper",
		},
		{
			name:            "empty ZK addrs → error before any connection",
			cfg:             Config{ZookeeperAddrs: []string{}, BootstrapBrokers: []string{"localhost:9092"}},
			wantErrContains: "ZooKeeper",
		},
		{
			name:            "nil bootstrap brokers → error before any connection",
			cfg:             Config{ZookeeperAddrs: []string{"localhost:2181"}, BootstrapBrokers: nil},
			wantErrContains: "bootstrap",
		},
		{
			name:            "empty bootstrap brokers → error before any connection",
			cfg:             Config{ZookeeperAddrs: []string{"localhost:2181"}, BootstrapBrokers: []string{}},
			wantErrContains: "bootstrap",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, err := Scan(tc.cfg)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if tc.wantErrContains != "" && !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErrContains)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// detectSchemaRegistry — unit tests
// ---------------------------------------------------------------------------

func TestDetectSchemaRegistry(t *testing.T) {
	t.Run("no SR keys → not detected", func(t *testing.T) {
		brokers := []dump.BrokerInfo{
			{Config: map[string]string{"bootstrap.servers": "b1:9092"}},
		}
		sr := detectSchemaRegistry(brokers)
		if sr.Detected {
			t.Error("expected Detected=false when no SR keys present")
		}
		if len(sr.ConfigKeysFound) != 0 {
			t.Errorf("expected empty ConfigKeysFound, got %v", sr.ConfigKeysFound)
		}
	})

	t.Run("schema.registry.url present → detected", func(t *testing.T) {
		brokers := []dump.BrokerInfo{
			{Config: map[string]string{"schema.registry.url": "http://sr:8081"}},
		}
		sr := detectSchemaRegistry(brokers)
		if !sr.Detected {
			t.Error("expected Detected=true")
		}
		if len(sr.ConfigKeysFound) == 0 {
			t.Error("expected ConfigKeysFound to be non-empty")
		}
		found := false
		for _, addr := range sr.BootstrapAddresses {
			if addr == "http://sr:8081" {
				found = true
			}
		}
		if !found {
			t.Errorf("expected BootstrapAddresses to contain SR URL, got %v", sr.BootstrapAddresses)
		}
	})

	t.Run("redacted SR URL excluded from BootstrapAddresses", func(t *testing.T) {
		brokers := []dump.BrokerInfo{
			{Config: map[string]string{"schema.registry.url": "[REDACTED]"}},
		}
		sr := detectSchemaRegistry(brokers)
		for _, addr := range sr.BootstrapAddresses {
			if addr == "[REDACTED]" {
				t.Error("redacted value must not appear in BootstrapAddresses")
			}
		}
	})

	t.Run("confluent.key.converter.schema.registry.url detected", func(t *testing.T) {
		brokers := []dump.BrokerInfo{
			{Config: map[string]string{
				"confluent.key.converter.schema.registry.url": "http://sr:8081",
			}},
		}
		sr := detectSchemaRegistry(brokers)
		if !sr.Detected {
			t.Error("expected Detected=true for confluent SR key")
		}
	})

	t.Run("empty broker list → not detected", func(t *testing.T) {
		sr := detectSchemaRegistry(nil)
		if sr.Detected {
			t.Error("expected Detected=false for empty broker list")
		}
	})
}

// ---------------------------------------------------------------------------
// splitHostPort — unit tests
// ---------------------------------------------------------------------------

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		addr     string
		wantHost string
		wantPort int
	}{
		{"broker1:9092", "broker1", 9092},
		{"192.168.1.1:9093", "192.168.1.1", 9093},
		{"[::1]:9092", "[::1]", 9092},
		{"noport", "noport", 0},
		{"", "", 0},
		{"host:badport", "host", 0},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.addr, func(t *testing.T) {
			host, port := splitHostPort(tc.addr)
			if host != tc.wantHost || port != tc.wantPort {
				t.Errorf("splitHostPort(%q) = (%q, %d), want (%q, %d)",
					tc.addr, host, port, tc.wantHost, tc.wantPort)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// detectMaxKafkaVersion — unit tests
// ---------------------------------------------------------------------------

func TestDetectMaxKafkaVersion(t *testing.T) {
	cases := []struct {
		name    string
		brokers []dump.BrokerInfo
		want    string
	}{
		{
			name: "picks highest semver (3.10.1 > 3.7.0 — string comparison trap)",
			brokers: []dump.BrokerInfo{
				{KafkaVersion: "3.6.0"},
				{KafkaVersion: "3.10.1"},
				{KafkaVersion: "3.7.0"},
			},
			want: "3.10.1",
		},
		{
			name:    "empty slice → empty string",
			brokers: nil,
			want:    "",
		},
		{
			name: "single broker",
			brokers: []dump.BrokerInfo{
				{KafkaVersion: "3.7.0"},
			},
			want: "3.7.0",
		},
		{
			name: "brokers with empty version string skipped",
			brokers: []dump.BrokerInfo{
				{KafkaVersion: ""},
				{KafkaVersion: "3.6.0"},
			},
			want: "3.6.0",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := detectMaxKafkaVersion(tc.brokers)
			if got != tc.want {
				t.Errorf("detectMaxKafkaVersion = %q, want %q", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// dialTimeout helper — unit test
// ---------------------------------------------------------------------------

func TestDialTimeout(t *testing.T) {
	t.Run("zero value returns 10s default", func(t *testing.T) {
		cfg := Config{}
		if cfg.dialTimeout() != 10e9 { // 10 * time.Second
			t.Errorf("expected 10s default, got %v", cfg.dialTimeout())
		}
	})

	t.Run("non-zero value returned as-is", func(t *testing.T) {
		cfg := Config{DialTimeout: 5e9} // 5s
		if cfg.dialTimeout() != 5e9 {
			t.Errorf("expected 5s, got %v", cfg.dialTimeout())
		}
	})
}

// ---------------------------------------------------------------------------
// parseClusterID — unit tests
// ---------------------------------------------------------------------------

func TestParseClusterID(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "valid JSON with id field",
			input: `{"version":"1","id":"JbQb_2SBT_yF-V49ZgYtQg"}`,
			want:  "JbQb_2SBT_yF-V49ZgYtQg",
		},
		{
			name:  "valid JSON with different formatting",
			input: ` { "id": "abc123", "version": "1" } `,
			want:  "abc123",
		},
		{
			name:  "invalid JSON falls back to raw string",
			input: `not-json`,
			want:  "not-json",
		},
		{
			name:  "JSON without id field falls back to raw string",
			input: `{"version":"1"}`,
			want:  `{"version":"1"}`,
		},
		{
			name:  "empty id in JSON falls back to raw string",
			input: `{"id":"","version":"1"}`,
			want:  `{"id":"","version":"1"}`,
		},
		{
			name:  "empty input returns empty string",
			input: "",
			want:  "",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			got := parseClusterID(tc.input)
			if got != tc.want {
				t.Errorf("parseClusterID(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}
