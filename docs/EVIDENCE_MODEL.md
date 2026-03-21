# Evidence Model — mongo-stig-audit

## Goal

Produce outputs that can support recurring assessment workflows, including annual security reviews in regulated environments.

## Current Result Document Structure

Each JSON result document includes:
- `schema_version`
- `tool`
- `target`
- `summary`
- `snapshot`
- `results`

## Required Finding Fields

Each finding should include:
- `check_id`
- `benchmark_control_id`
- `title`
- `status`
- `severity`
- `category`
- `fedramp_control`
- `nist_800_53_controls`
- `description`
- `rationale`
- `actual`
- `expected`
- `remediation`
- `references`
- `evidence_type`
- `evidence`

## Evidence Item Shape

Each evidence item should capture:
- `source` — normalized internal source name such as `cmdLineOpts.parsed.net.bindIp` or `serverStatus.security.authentication`
- `value` — raw or normalized observation
- `command` — collection command used, when applicable

This supports two different readers:
1. engineers who need the raw technical observation
2. assessors who need traceability for how that observation was derived

## Snapshot Model

The top-level `snapshot` is intended to preserve supporting context, not just individual pass/fail outputs. It currently captures:
- `getCmdLineOpts()` output when available
- `serverStatus()` output when available
- detected MongoDB version
- command log tail
- last execution error
- container/pod metadata where applicable

## Evidence Types

- `runtime-config`
- `container-runtime`
- `network-exposure`
- `manual-review`
- `deployment-manifest`
- `image-supply-chain`

## Assessment Warning

Absence of an automated finding must not be interpreted as control satisfaction unless the relevant benchmark control explicitly defines the automated evidence as sufficient.

## Near-Term Gaps

Still planned or still needing stronger validation:
- explicit validation across both `mongo` and `mongosh` shells
- clearer distinction between bootstrap-state findings and steady-state misconfiguration
- signed/hashed evidence packaging
- clearer distinction between automated sufficiency vs manual-review-required controls
