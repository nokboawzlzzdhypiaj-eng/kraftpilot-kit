# AGENTS.md — kraftpilot-cli

## What this repo is
The open-source Go CLI scanner for KraftPilot. Implements Component A
(ZooKeeper + AdminClient scanner) and Component C (Verification Matrix /
rules engine) as a single binary. This is a PUBLIC repo — it will be
cloned by strangers.

## Specs to read before writing any code
Before starting any task, read the relevant spec file(s) from
../context/specs/ — that directory sits outside this repo and is never
committed here:
  - CLI scanner + cluster_dump.json schema → ../context/specs/component-a-cli-scanner.md
  - Rules engine / Verification Matrix     → ../context/specs/component-c-rules-engine.md
  - Testing approach                       → ../context/ops/testing-strategy.md

## Hard rules
- NEVER copy, quote, reference, or embed content from ../context/ into
  any file committed in this repo. That folder contains private business
  context (pricing, ICP, GTM plans). This repo is public; context/ is not.
- NEVER add a dependency that phones home, sends telemetry, or makes any
  outbound network call not explicitly initiated by the user.
- Credential-shaped keys (jaas.config, password, secret, ssl.keystore,
  sasl.jaas.config) must be stripped BEFORE anything touches disk.
  There is no exception to this rule.
- SCRAM credential znodes: read node NAMES only, never VALUES.
- No panics in hot paths. Explicit error returns only.
- Table-driven tests as the default pattern for all rules engine logic.

## Repository topology
This repo (kraftpilot-cli/) is one of three sibling directories inside
the parent kraftpilot/ folder:
  - context/             — specs and planning docs (not a code repo)
  - kraftpilot-cli/      — this repo (public)
  - kraftpilot-platform/ — report generator + web UI (private, separate repo)

Scope all file operations to kraftpilot-cli/ only. Do not create or
edit files in sibling directories.

## Stack
Go 1.23+. Standard library preferred. Cobra for CLI flags. No ORM,
no framework. Docker Compose for integration tests (see testing-strategy.md).
