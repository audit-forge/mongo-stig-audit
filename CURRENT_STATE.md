# Mongo Current State

Last updated: 2026-03-28

## Status

**Feature-complete, pre-release — blocked on live validation matrix**

Implementation is substantially complete. All 59 unit tests pass. The repo is
not yet publicly released because the validation matrix across MongoDB versions
(4.x / 5.x / 6.x / 8.x) has not been run end-to-end in a clean environment.

## What is true right now

- 30 security checks implemented across 7 categories (auth, encryption, network,
  authz, logging, container, version/CVE)
- Full framework mappings: NIST 800-53, NIST 800-171, CMMC 2.0, MITRE ATT&CK/D3FEND
- Three execution modes: docker, kubectl, direct
- Shell auto-detection: mongosh (6.0+) and legacy mongo (<6.0)
- TLS connection string bug fixed: was using `mongodb+srv`, now uses `mongodb://?tls=true`
- Output formats: terminal, JSON, SARIF 2.1.0, CSV, evidence bundle (zip)
- CVE/KEV scanning via NVD API v2 and CISA KEV catalog with 24-hour cache
- Unit test suite: 59 tests, all pass (Python 3.9+, no third-party deps)
- Supporting docs: METHODOLOGY, ASSESSOR_GUIDE, EVIDENCE_MODEL, CVE_SCANNING,
  RUN_BENCHMARK, WIZ_SETUP

## Release blockers

1. **Live validation not complete** — version matrix (4.x, 5.x, 6.x, 8.x) has
   not been executed against actual containers in a clean environment since the
   mongosh/mongo shell detection was added. Baseline (8.2.6) and legacy (4.0.0)
   execution was confirmed previously but needs a clean re-run.
2. **kubectl mode unvalidated** — kubernetes exec path has not been exercised
   against a real pod; only unit-tested with fixture data.
3. **Hardened-config path unvalidated** — authenticated + TLS run against a
   hardened fixture has not been documented with a clean evidence artifact.

## Next recommended steps

1. Spin up docker containers for mongo:4.x, mongo:5.x, mongo:6.x, mongo:8.x
2. Run the full check suite against each (using `--skip-cve` for speed on most)
3. Document actual result matrices in `reports/`
4. Run one authenticated + TLS hardened-fixture pass and capture the bundle
5. Once all four version runs produce clean output, update this file to "v1.0 READY"
   and cut a release tag

## Cleanup rules

- Generated files belong in local ignored `output/` only; do not treat them as source
- Historical reports in `reports/` and `STATUS-SUMMARY-*.md` are reference only
- This file is the canonical quick-read until a v1.0 boundary tag exists
