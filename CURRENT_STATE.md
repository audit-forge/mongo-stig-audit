# Mongo Current State

Last updated: 2026-03-29 (kubectl live validation added)

## Status

**v1.0 READY — live validation complete, two bugs fixed overnight**

All three former release blockers are resolved. Two bugs were discovered during
live validation and fixed. The tool is ready for a v1.0 tag.

## Live Validation Matrix (2026-03-29)

All runs used `--skip-cve` (compliance-only). All containers are community
edition defaults; no special configuration unless noted.

| Version | Image | Container | Connected | PASS | FAIL | WARN | ERROR | SKIP |
|---------|-------|-----------|-----------|------|------|------|-------|------|
| 4.0.0 | mongo:4.0.0 | mongo-vulnerable | ✓ | 8 | 7 | 11 | 0 | 3 |
| 5.0.32 | mongo:5.0 | mongo-5x | ✓ | 8 | 7 | 11 | 0 | 3 |
| 6.0.27 | mongo:6.0 | mongo-6x | ✓ | 8 | 7 | 11 | 0 | 3 |
| 8.2.6 | mongo:latest | mongo-baseline | ✓ | 8 | 7 | 11 | 0 | 3 |

All four default containers produce identical results (expected: all are
unconfigured). Shell detection: mongo (4.x), mongosh (5.x+).

## Auth + TLS Hardened Validation (2026-03-29)

Container: mongo:latest (8.2.6) started with `--auth --tlsMode requireTLS
--tlsCertificateKeyFile /certs/server.pem --tlsCAFile /certs/ca.crt
--tlsAllowConnectionsWithoutCertificates`

Command: `python audit.py --mode docker --container mongo-hardened-tls
--username tlsadmin --password TlsPass2026 --tls --skip-cve --bundle ...`

Results: PASS 15 | FAIL 3 | WARN 9 | ERROR 0 | SKIP 2

Auth/TLS checks that correctly resolved to PASS:
- MO-AUTH-001: `security.authorization=enabled` ✓
- MO-AUTH-002: SCRAM-SHA-256 on all users ✓
- MO-AUTH-004: admin user with credentials ✓
- MO-AUTH-005: RBAC enabled ✓
- MO-ENC-001: `net.tls.mode=requireTLS` ✓
- MO-ENC-004: CA file and cert key file configured ✓

Remaining FAILs are legitimate defaults (not hardened):
- MO-NET-001: `bindIp=*` (docker default)
- MO-CONT-001: running as root (docker default)
- MO-CONT-005: no resource limits (docker default)

Evidence bundle: `output/v8_hardened_tls_bundle.zip`

## Auth-Only Hardened Validation (2026-03-29)

Container: mongo:latest (8.2.6) started with `--auth`

Command: `python3 audit.py --mode docker --container mongo-hardened-auth
--username specialadmin --password 'P@ss#W0rd!' --auth-db admin --skip-cve`

Results: PASS 13 | FAIL 4 | WARN 9 | ERROR 0 | SKIP 3

Auth checks that correctly resolved to PASS (vs baseline): MO-AUTH-001,
MO-AUTH-002, MO-AUTH-004, MO-AUTH-005. TLS checks FAIL as expected (not
configured). URL-encoding fix verified: special-char password (`P@ss#W0rd!`)
connects correctly.

## kubectl Mode Assessment (2026-03-29 — LIVE VALIDATED)

kubectl mode has been exercised against a live pod in a local kind cluster
(`kind-neep-smoke`, context `kind-neep-smoke`).

**Test environment:** kind cluster, pod `mongo-kube-audit` (mongo:latest,
no auth, no TLS), namespace `default`.

Command: `python3 audit.py --mode kubectl --pod mongo-kube-audit
--namespace default --skip-cve`

Results: PASS 8 | FAIL 7 | WARN 11 | ERROR 0 | SKIP 3 (matches docker
baseline — same unconfigured MongoDB defaults). Connected: True.

**Assessment**: kubectl mode is fully validated end-to-end against a live
pod. All checks execute correctly. The exec path `kubectl exec -n <ns>
<pod> --` works identically to `docker exec <container>`. Known limitation:
caller must have `kubectl exec` RBAC permissions on the target pod.

## Bugs Fixed Overnight (2026-03-29)

### Bug 1: JSON parsing failure on multi-line mongosh output

**File**: `runner.py` — `admin_command()`

**Root cause**: The original parser filtered stdout for lines starting with `{`
or `[`, producing only the opening brace `{` for pretty-printed multi-line
JSON. `json.loads("{")` raises JSONDecodeError; the fallback was not reached
because `"{"` is a truthy string. Result: `{"_raw": ..., "_returncode": 0}`
was returned instead of the parsed document.

**Impact**: All checks reading `getCmdLineOpts` (auth, TLS, network config)
would see empty values on authenticated connections, causing false FAIL results
on hardened containers. Unconfigured containers were unaffected because empty
values accidentally matched the "not configured" expected state.

**Fix**: Try `json.loads(stdout)` directly first; fall back to the
line-filter approach only on failure.

### Bug 2: Password special characters not URL-encoded in connection string

**File**: `runner.py` — `_connection_string()`

**Root cause**: Credentials were interpolated raw into the URI:
`f"{username}:{password}@"`. A password containing `@`, `#`, `:`, `!`, etc.
breaks URI parsing — `P@ss#W0rd!` would be interpreted as `user=...P`,
`host=ss#W0rd!`.

**Impact**: Any user passing a password with `@`, `#`, `:`, `/`, `?`, `[`,
`]`, `%`, or `!` would get `Connected: False` and all checks would ERROR.
Silent failure with no actionable error message.

**Fix**: `from urllib.parse import quote_plus`; encode both username and
password before embedding in URI.

## What Is True Right Now

- 30 security checks implemented across 7 categories
- Full framework mappings: NIST 800-53, NIST 800-171, CMMC 2.0, MITRE ATT&CK/D3FEND
- Three execution modes: docker, kubectl, direct
- Shell auto-detection: mongosh (6.0+) and legacy mongo (<6.0)
- TLS connection string uses `mongodb://?tls=true` (correct; not `mongodb+srv`)
- Output formats: terminal, JSON, SARIF 2.1.0, CSV, evidence bundle (zip)
- CVE/KEV scanning via NVD API v2 and CISA KEV catalog with 24-hour cache
- Unit test suite: 67 tests, all pass (Python 3.9+, no third-party deps)

## Known Limitations (Document in Release Notes)

1. **TLS with self-signed certs requires CA trust store setup.** The `--tls`
   flag adds `?tls=true` to the connection URI. For self-signed or private CA
   certs, the CA must be installed in the container's system trust store
   (`update-ca-certificates`) or in Node.js's trusted roots. The tool does not
   expose a `--tls-ca-file` parameter. Users with proper CA-signed certs (or
   enterprise CAs in system trust) are unaffected.

2. **kubectl mode validated against live pod (2026-03-29).** Exercised against
   `mongo:latest` pod in a local kind cluster. Produces correct results. Requires
   caller to have `kubectl exec` RBAC permissions on the target pod.

3. **MongoDB Enterprise-only features always WARN.** Audit logging
   (`MO-LOG-001`) and native encryption at rest (`MO-ENC-005`) require
   Enterprise. These will always produce WARN for Community Edition instances.
   This is accurate and expected.

## Release Recommendation

Tag v1.0. Known limitations are documented and not defects — they are
architectural constraints or scoping choices that have been verified and
understood.
