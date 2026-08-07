package dump

import (
	"encoding/json"
	"testing"
)

// TestClusterDumpMarshal constructs a zero-value ClusterDump and round-trips
// it through JSON marshal/unmarshal. This is a compile and type-validity check
// only — it does not assert that the data is semantically correct.
func TestClusterDumpMarshal(t *testing.T) {
	// Ensure VerificationResults sub-slices are non-nil so they serialise as
	// empty JSON arrays rather than null, matching the schema invariant.
	dump := ClusterDump{
		SchemaVersion:     "1",
		ScanTimestamp:     "2026-01-01T00:00:00Z",
		KraftpilotVersion: "0.0.0",
		Anonymized:        false,
		VerificationResults: VerificationResults{
			HardBlockers: []Finding{},
			Warnings:     []Finding{},
			Info:         []Finding{},
			Passed:       []PassedRule{},
		},
		SanitizationReport: SanitizationReport{
			RedactedKeys:    []string{},
			TotalRedactions: 0,
		},
	}

	data, err := json.Marshal(dump)
	if err != nil {
		t.Fatalf("json.Marshal(ClusterDump{}) failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("json.Marshal produced empty output")
	}

	var roundtripped ClusterDump
	if err := json.Unmarshal(data, &roundtripped); err != nil {
		t.Fatalf("json.Unmarshal back into ClusterDump failed: %v", err)
	}
	if roundtripped.SchemaVersion != "1" {
		t.Errorf("schema_version round-trip: got %q, want %q", roundtripped.SchemaVersion, "1")
	}
}

// TestVerificationResultsNeverNil documents the schema invariant that
// VerificationResults sub-slices must not serialise as JSON null.
func TestVerificationResultsNeverNil(t *testing.T) {
	vr := VerificationResults{
		HardBlockers: []Finding{},
		Warnings:     []Finding{},
		Info:         []Finding{},
		Passed:       []PassedRule{},
	}

	data, err := json.Marshal(vr)
	if err != nil {
		t.Fatalf("json.Marshal(VerificationResults{}) failed: %v", err)
	}

	// None of the arrays should be "null" in the output.
	out := string(data)
	for _, field := range []string{`"hard_blockers":null`, `"warnings":null`, `"info":null`, `"passed":null`} {
		if contains(out, field) {
			t.Errorf("serialised VerificationResults contains %q — empty slices must be used, not nil", field)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
