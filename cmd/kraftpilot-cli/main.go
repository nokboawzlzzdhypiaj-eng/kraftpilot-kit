package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Vatsal-Chaudhary/kraftpilot-cli/internal/rules"
	"github.com/Vatsal-Chaudhary/kraftpilot-cli/internal/scanner"
)

// exitCode constants let CI/scripts act on results without parsing JSON.
const (
	exitOK       = 0 // scan completed, zero hard blockers
	exitFailed   = 1 // flag validation error or scan/connection failure
	exitBlockers = 2 // scan completed but hard blockers found
)

func main() {
	if err := newRootCmd().Execute(); err != nil {
		// cobra already printed the error; just set the exit code.
		os.Exit(exitFailed)
	}
}

func newRootCmd() *cobra.Command {
	var (
		zookeeper string
		bootstrap string
		output    string
		anonymize bool
		pretty    bool
	)

	cmd := &cobra.Command{
		Use:   "kraftpilot-cli",
		Short: "KraftPilot CLI — Kafka/KRaft migration readiness scanner",
		Long: `kraftpilot-cli connects to your Kafka cluster via ZooKeeper and the
Kafka AdminClient API, collects configuration and topology data, evaluates
migration-readiness rules, and writes a cluster_dump.json report.

Exit codes:
  0  Scan completed — zero hard blockers.
  1  Scan failed (connection error, missing flags).
  2  Scan completed — hard blockers found; cluster is NOT ready.`,
		// SilenceUsage prevents cobra from dumping the full usage block every
		// time RunE returns an error (flag errors still print their own message).
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			code, err := run(zookeeper, bootstrap, output, anonymize, pretty)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
			}
			// RunE's error path sets exit 1 via cobra; for exit 2 we call
			// os.Exit directly so the error message is already printed above.
			if code == exitBlockers {
				os.Exit(exitBlockers)
			}
			if err != nil {
				return err // triggers cobra's os.Exit(1) path
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&zookeeper, "zookeeper", "", "Comma-separated ZooKeeper ensemble addresses (e.g. zk1:2181,zk2:2181)")
	cmd.Flags().StringVar(&bootstrap, "bootstrap", "", "Comma-separated Kafka broker bootstrap list (e.g. broker1:9092,broker2:9092)")
	cmd.Flags().StringVar(&output, "output", "./cluster_dump.json", `Output path for cluster_dump.json. Use "-" to write to stdout`)
	cmd.Flags().BoolVar(&anonymize, "anonymize", false, "Replace topic names, SCRAM usernames, and broker hostnames with SHA-256 hashes")
	cmd.Flags().BoolVar(&pretty, "pretty", false, "Pretty-print the output JSON with 2-space indentation")

	return cmd
}

// run is the application entry point, separated from main() so that it can
// return a numeric exit code alongside an error for clean error handling.
func run(zookeeper, bootstrap, output string, anonymize, pretty bool) (int, error) {
	// ------------------------------------------------------------------
	// Step 1: Validate required flags.
	// ------------------------------------------------------------------
	if strings.TrimSpace(zookeeper) == "" {
		return exitFailed, fmt.Errorf("--zookeeper is required (e.g. --zookeeper localhost:2181)")
	}
	if strings.TrimSpace(bootstrap) == "" {
		return exitFailed, fmt.Errorf("--bootstrap is required (e.g. --bootstrap localhost:9092)")
	}

	zkAddrs := splitCSV(zookeeper)
	bootstrapBrokers := splitCSV(bootstrap)

	// ------------------------------------------------------------------
	// Step 2: Run the scanner (Component A).
	// ------------------------------------------------------------------
	cfg := scanner.Config{
		ZookeeperAddrs:   zkAddrs,
		BootstrapBrokers: bootstrapBrokers,
		Anonymize:        anonymize,
	}

	clusterDump, err := scanner.Scan(cfg)
	if err != nil {
		return exitFailed, fmt.Errorf("scanner: %w", err)
	}

	// ------------------------------------------------------------------
	// Step 3: Run the rules engine (Component C).
	// ------------------------------------------------------------------
	clusterDump.VerificationResults = rules.Run(clusterDump)

	// ------------------------------------------------------------------
	// Step 4: Marshal to JSON.
	// ------------------------------------------------------------------
	var jsonBytes []byte
	if pretty {
		jsonBytes, err = json.MarshalIndent(clusterDump, "", "  ")
	} else {
		jsonBytes, err = json.Marshal(clusterDump)
	}
	if err != nil {
		return exitFailed, fmt.Errorf("marshal output: %w", err)
	}
	// Always terminate with a newline so pipes / shell prompts behave.
	jsonBytes = append(jsonBytes, '\n')

	// ------------------------------------------------------------------
	// Step 5: Write output — stdout or file.
	// ------------------------------------------------------------------
	outputLabel := output
	if output == "-" {
		if _, err := os.Stdout.Write(jsonBytes); err != nil {
			return exitFailed, fmt.Errorf("write stdout: %w", err)
		}
		outputLabel = "stdout"
	} else {
		if err := os.WriteFile(output, jsonBytes, 0o644); err != nil {
			return exitFailed, fmt.Errorf("write output file %q: %w", output, err)
		}
	}

	// ------------------------------------------------------------------
	// Step 6: Print human-readable summary to stderr.
	//         (Stderr keeps stdout clean for pipe usage.)
	// ------------------------------------------------------------------
	vr := clusterDump.VerificationResults
	nBlockers := len(vr.HardBlockers)
	nWarnings := len(vr.Warnings)
	nInfo := len(vr.Info)
	nPassed := len(vr.Passed)

	fmt.Fprintln(os.Stderr, "Scan complete.")
	fmt.Fprintf(os.Stderr, "Hard blockers : %d\n", nBlockers)
	fmt.Fprintf(os.Stderr, "Warnings      : %d\n", nWarnings)
	fmt.Fprintf(os.Stderr, "Info          : %d\n", nInfo)
	fmt.Fprintf(os.Stderr, "Passed rules  : %d\n", nPassed)
	fmt.Fprintf(os.Stderr, "Output        : %s\n", outputLabel)

	switch {
	case nBlockers > 0:
		fmt.Fprintln(os.Stderr, "Cluster is NOT ready for KRaft migration. See output for details.")
		return exitBlockers, nil
	case nWarnings == 0:
		fmt.Fprintln(os.Stderr, "Cluster appears ready for KRaft migration.")
	default:
		fmt.Fprintln(os.Stderr, "Cluster has warnings. Review before proceeding.")
	}

	return exitOK, nil
}

// splitCSV splits a comma-separated string and trims whitespace from each
// token. Empty tokens (e.g. from a trailing comma) are omitted.
func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
