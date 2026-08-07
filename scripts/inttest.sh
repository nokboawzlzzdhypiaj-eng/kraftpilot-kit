#!/usr/bin/env bash
# scripts/inttest.sh — KraftPilot CLI integration test runner.
#
# Orchestrates the full integration test cycle:
#   1. Brings up Docker Compose services and waits for health.
#   2. Builds the CLI binary.
#   3. Runs the binary against both brokers to produce dump files.
#   4. Executes the Go integration tests that assert on those dumps.
#   5. Tears down Docker Compose.
#   6. Exits with the test exit code.
#
# Run from the repository root (kraftpilot-cli/):
#   ./scripts/inttest.sh
#
# Requirements:
#   - docker compose (V2 plugin) available on PATH
#   - go 1.23+ on PATH
#   - ports 2181, 9092, 9093 free on the host
set -euo pipefail

# ────────────────────────────────────────────────────────────────────────────
# Configuration
# ────────────────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BINARY_PATH="/tmp/kraftpilot-cli-test"
CLEAN_DUMP="/tmp/clean_dump.json"
DIRTY_DUMP="/tmp/dirty_dump.json"

CLEAN_ZK="localhost:2181"
DIRTY_ZK="localhost:2182"
CLEAN_BOOTSTRAP="localhost:9092"
DIRTY_BOOTSTRAP="localhost:9093"

HEALTHCHECK_TIMEOUT=90   # seconds to wait for both brokers to be healthy
HEALTHCHECK_INTERVAL=5   # seconds between polls

# ────────────────────────────────────────────────────────────────────────────
# Helpers
# ────────────────────────────────────────────────────────────────────────────
log()  { echo "[inttest] $*" >&2; }
fail() { echo "[inttest] FATAL: $*" >&2; exit 1; }

# wait_healthy <service-name> <test-command...>
# Polls <test-command> every HEALTHCHECK_INTERVAL seconds until it exits 0,
# or until HEALTHCHECK_TIMEOUT seconds have elapsed.
wait_healthy() {
    local service="$1"
    shift
    local cmd=("$@")
    local elapsed=0

    log "Waiting for ${service} to become healthy…"
    while true; do
        if "${cmd[@]}" >/dev/null 2>&1; then
            log "${service} is healthy."
            return 0
        fi
        if (( elapsed >= HEALTHCHECK_TIMEOUT )); then
            fail "${service} did not become healthy within ${HEALTHCHECK_TIMEOUT}s."
        fi
        sleep "${HEALTHCHECK_INTERVAL}"
        (( elapsed += HEALTHCHECK_INTERVAL ))
    done
}

# ────────────────────────────────────────────────────────────────────────────
# Cleanup trap — always bring compose down, even on failure.
# ────────────────────────────────────────────────────────────────────────────
cleanup() {
    local exit_code=$?
    log "Running docker compose down…"
    docker compose -f "${REPO_ROOT}/docker-compose.yml" down --remove-orphans >/dev/null 2>&1 || true
    exit "${exit_code}"
}
trap cleanup EXIT

# ────────────────────────────────────────────────────────────────────────────
# Step 1: Bring up Docker Compose
# ────────────────────────────────────────────────────────────────────────────
log "Starting Docker Compose services…"
docker compose -f "${REPO_ROOT}/docker-compose.yml" up -d

# ────────────────────────────────────────────────────────────────────────────
# Step 2: Wait for both Kafka brokers to be healthy.
#
# We probe via kafka-topics --list rather than relying solely on Docker's
# healthcheck status, because the compose --wait flag may time out before the
# Kafka listeners are ready to accept connections from the host.
# ────────────────────────────────────────────────────────────────────────────
wait_healthy "kafka (clean, port 9092)" \
    docker compose -f "${REPO_ROOT}/docker-compose.yml" \
        exec -T kafka \
        kafka-topics --bootstrap-server localhost:29092 --list

wait_healthy "kafka-bad (dirty, port 9093)" \
    docker compose -f "${REPO_ROOT}/docker-compose.yml" \
        exec -T kafka-bad \
        kafka-topics --bootstrap-server localhost:29093 --list

# ────────────────────────────────────────────────────────────────────────────
# Step 3: Build the CLI binary
# ────────────────────────────────────────────────────────────────────────────
log "Building kraftpilot-cli binary → ${BINARY_PATH}"
go build -o "${BINARY_PATH}" "${REPO_ROOT}/cmd/kraftpilot-cli"

# ────────────────────────────────────────────────────────────────────────────
# Step 4: Run against the clean broker
# ────────────────────────────────────────────────────────────────────────────
log "Scanning clean broker → ${CLEAN_DUMP}"
"${BINARY_PATH}" \
    --zookeeper "${CLEAN_ZK}" \
    --bootstrap "${CLEAN_BOOTSTRAP}" \
    --output    "${CLEAN_DUMP}" \
    --pretty \
    2>&1 | sed 's/^/  [clean] /' >&2 || true
# We use || true because exit code 2 (hard blockers) is a valid non-failure for
# the script itself; the Go test will assert on the actual content.

# ────────────────────────────────────────────────────────────────────────────
# Step 5: Run against the dirty broker
# ────────────────────────────────────────────────────────────────────────────
log "Scanning dirty broker → ${DIRTY_DUMP}"
"${BINARY_PATH}" \
    --zookeeper "${DIRTY_ZK}" \
    --bootstrap "${DIRTY_BOOTSTRAP}" \
    --output    "${DIRTY_DUMP}" \
    --pretty \
    2>&1 | sed 's/^/  [dirty] /' >&2 || true

# ────────────────────────────────────────────────────────────────────────────
# Step 6: Run Go integration tests
# ────────────────────────────────────────────────────────────────────────────
log "Running Go integration tests (./internal/integration/... -tags integration)…"
# Capture test exit code without triggering set -e.
set +e
go test \
    -v \
    -tags integration \
    -timeout 5m \
    "${REPO_ROOT}/internal/integration/..."
TEST_EXIT=$?
set -e

# ────────────────────────────────────────────────────────────────────────────
# Done — cleanup trap will run docker compose down.
# ────────────────────────────────────────────────────────────────────────────
if (( TEST_EXIT == 0 )); then
    log "All integration tests PASSED."
else
    log "Integration tests FAILED (exit ${TEST_EXIT})."
fi

exit "${TEST_EXIT}"
