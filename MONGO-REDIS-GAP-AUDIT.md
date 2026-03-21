# MongoDB vs Redis Pattern Gap Audit

_Date: 2026-03-20_

## Goal

Make `mongo-stig-audit` match the quality bar and release discipline already used for `redis-stig-audit`, then keep Mongo private until it passes the same validation gate.

## What already matches

- Core repo shape exists: `audit.py`, `runner.py`, `checks/`, `mappings/`, `output/`, `benchmarks/`, `docs/`, `test/`
- Output surfaces exist: terminal, JSON, SARIF, CSV, evidence bundle
- Community-draft disclaimer language already exists in README
- Benchmark file exists
- CVE scan support exists
- Standard-library-first packaging is already in place

## Gaps to close

### 1. Runner compatibility and execution reliability
**Status:** BLOCKING

Mongo currently has a known compatibility problem on older versions.

Required:
- support both `mongo` and `mongosh`
- verify behavior across MongoDB 4.x / 5.x / 6.x / 8.x
- harden JSON parsing differences between legacy shell and modern shell
- document supported-version matrix in README

### 2. Redis-style documentation completeness
**Status:** HIGH

Redis is more complete and submission-oriented.

Mongo is missing or appears to be missing these Redis-style artifacts:
- `docs/METHODOLOGY.md`
- `docs/ASSESSOR_GUIDE.md`
- `docs/EVIDENCE_MODEL.md`
- `docs/WIZ_SETUP.md` (if Wiz/export path is supported or intended)
- stronger benchmark/README alignment around draft/non-official status
- pre-submission validation report in `reports/`
- security hardening / readiness report comparable to Redis
- explicit test plan/readme covering fixtures and validation scenarios

### 3. Validation/reporting discipline
**Status:** HIGH

Redis has a clearer pre-publication validation story.

Mongo needs:
- a repeatable fixture test plan
- baseline test
- hardened test
- vulnerable / older-version test
- output artifact validation (JSON, SARIF, CSV, bundle)
- written validation report before public release
- known-issues gate so release is blocked if critical compatibility issues remain

### 4. Project maturity / packaging parity
**Status:** MEDIUM

Mongo packaging is still more drafty than Redis.

Differences observed:
- Redis is `0.3.0` and marked Beta; Mongo is `0.1.0` Alpha/draft
- Mongo still has `requirements.txt` even though README says no dependencies
- Redis README is broader and more assessor-facing
- Mongo should align versioning, release notes, and public-facing maturity once validated

### 5. Test fixtures and harness
**Status:** HIGH

Redis has clearer test planning artifacts. Mongo needs a more explicit fixture matrix and repeatable commands for:
- insecure baseline container
- hardened container
- older vulnerable version
- optional kubectl mode coverage
- optional direct mode coverage

## Release gate for MongoDB

MongoDB is **not public-ready** until all of the following are true:

1. Legacy shell compatibility bug is fixed
2. Multi-version testing passes
3. Baseline + hardened + vulnerable fixture tests are documented
4. JSON/SARIF/CSV/bundle outputs are validated
5. README/benchmark/docs are consistent with Redis-level quality
6. Pre-submission validation report is written
7. No critical known issues remain

## Execution order

1. Fix runner + compatibility layer
2. Add missing Redis-style docs/artifacts
3. Build a repeatable Mongo validation harness
4. Run full validation and write reports
5. Keep private until the gate is passed
