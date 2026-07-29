# kraftpilot-kit

A read-only CLI that tells you whether your Kafka cluster is ready to
migrate from ZooKeeper to KRaft — and exactly what's blocking it if not.

Kafka 4.0 removed ZooKeeper support entirely. If you're running
self-managed Kafka on ZooKeeper, migration is no longer optional.
KraftPilot scans your cluster and gives you a concrete answer before
you touch anything.

## What it does

Connects to your ZooKeeper ensemble and Kafka brokers, runs 10
validation checks, and reports:

- **Hard blockers** — things that will cause the migration to fail
  (wrong Kafka version, mismatched inter-broker protocol, failed
  log directories)
- **Warnings** — things that need attention before cutover
  (deprecated configs that break broker startup in KRaft mode)
- **Info** — baselines you'll need later (ACL count, SCRAM user
  count, controller quorum sizing recommendation)
- **Passed rules** — checks that are clean

Output is a `cluster_dump.json` you keep. Nothing is sent anywhere.

## Privacy

The scanner runs entirely inside your network. It:

- Never makes outbound connections
- Strips credentials before anything touches disk — any config key
  matching `password`, `secret`, `jaas`, or `keystore` is replaced
  with `[REDACTED]`
- Reads SASL/SCRAM user counts from ZooKeeper node names only —
  never reads credential values (the salted hashes)
- Optionally hashes topic names client-side with `--anonymize` if
  your topic names are sensitive

The source code is here. Read it before you run it.

## Requirements

- Kafka 3.6.0 or higher (the migration floor — below this,
  KRaft migration is not supported upstream)
- Network access to your ZooKeeper ensemble and at least one
  Kafka broker
- No Go installation required if you use the pre-built binary

## Install

**Pre-built binary (Linux / macOS):**
Download the binary for your platform from
[GitHub Releases](https://github.com/Vatsal-Chaudhary/kraftpilot-cli/releases),
verify the checksum, and run it.

```bash
# example for linux/amd64
curl -Lo kraftpilot https://github.com/Vatsal-Chaudhary/kraftpilot-cli/releases/latest/download/kraftpilot-cli_0.1.0_linux_amd64.tar.gz
# verify checksum against checksums.txt before running
```

**From source:**
```bash
go install github.com/Vatsal-Chaudhary/kraftpilot-cli/cmd/kraftpilot-cli@latest
```

## Usage

```bash
kraftpilot \
  --zookeeper localhost:2181 \
  --bootstrap  localhost:9092 \
  --output     cluster_dump.json \
  --pretty
```

**Flags:**

| Flag | Required | Description |
|------|----------|-------------|
| `--zookeeper` | Yes | ZooKeeper ensemble address(es), comma-separated |
| `--bootstrap` | Yes | Kafka broker bootstrap list, comma-separated |
| `--output` | No | Output path for cluster_dump.json (default: ./cluster_dump.json). Use `-` for stdout |
| `--pretty` | No | Pretty-print JSON output |
| `--anonymize` | No | Hash topic names with SHA-256 before writing output |

**Exit codes:**

| Code | Meaning |
|------|---------|
| 0 | Scan complete, no hard blockers |
| 1 | Scan failed (connection error or missing flags) |
| 2 | Scan complete, hard blockers found |

Exit code 2 makes it scriptable — you can gate a deployment pipeline
on `kraftpilot ... && echo "safe to proceed"`.

## Example output

```
Scan complete.
Hard blockers : 1
Warnings      : 2
Info          : 4
Passed rules  : 5
Output        : cluster_dump.json
Cluster is NOT ready for KRaft migration. See output for details.
```

## What it checks

| Rule | Severity | Condition |
|------|----------|-----------|
| Version floor | BLOCKER | Any broker below Kafka 3.6.0 |
| IBP mismatch | BLOCKER | `inter.broker.protocol.version` differs across brokers or below 3.6 |
| JBOD failure | BLOCKER / WARNING | Offline log directory (blocker below 3.7, warning at 3.7+) |
| Cluster ID mismatch | BLOCKER | ZooKeeper and AdminClient cluster IDs differ (means a controller was formatted with a fresh ID — brokers will reject it) |
| log.message.format.version | WARNING | Config is present — has no KRaft equivalent, broker startup fails if not removed before Phase 4 |
| ZK timeout configs | INFO | Present — must be removed at Phase 4 only, not before |
| Schema Registry bootstrap | WARNING | Single-broker bootstrap list — rolling restarts in Phase 3 will cause brief outages |
| ACL count snapshot | INFO | Baseline for post-migration comparison |
| SCRAM user count snapshot | INFO | Baseline for post-migration comparison |
| Controller quorum sizing | INFO | Partition-count-based quorum recommendation |

## What it doesn't do

- It doesn't fix anything
- It doesn't migrate anything
- It doesn't require any Kafka version below your floor to change
  anything before you're ready

A detailed per-broker migration playbook (exact commands, config diffs, and verification steps for each phase) is available as a paid report — coming soon.

## License

MIT
