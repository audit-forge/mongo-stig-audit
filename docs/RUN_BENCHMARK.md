# Running the MongoDB Security Benchmark

This guide covers how to run mongo-stig-audit against MongoDB instances in various environments.

---

## Prerequisites

- **Python 3.9+** — `python3 --version`
- **mongosh** (MongoDB Shell) — available in the container or on the audit host
  - Install: https://www.mongodb.com/docs/mongodb-shell/install/
- **Docker** (for `--mode docker`) — `docker --version`
- **kubectl** (for `--mode kubectl`) — `kubectl version`
- Network access to the MongoDB instance

---

## Installation

```bash
git clone https://github.com/audit-forge/mongo-stig-audit.git
cd mongo-stig-audit
```

No pip installation required — zero dependencies beyond the Python standard library.

Verify:
```bash
python audit.py --help
```

---

## Running the Audit

### Docker Mode

Audit a MongoDB container by name:

```bash
python audit.py --mode docker --container my-mongo
```

With authentication:
```bash
python audit.py --mode docker --container my-mongo \
  --username admin --password 'MySecretPass' \
  --auth-db admin
```

With TLS:
```bash
python audit.py --mode docker --container my-mongo \
  --username admin --password 'MySecretPass' \
  --tls
```

### Kubernetes Mode

Audit a MongoDB pod:

```bash
python audit.py --mode kubectl \
  --pod mongo-0 \
  --namespace mongodb
```

With authentication:
```bash
python audit.py --mode kubectl \
  --pod mongo-0 \
  --namespace mongodb \
  --username admin \
  --password 'MySecretPass'
```

### Direct Mode

Audit a MongoDB instance accessible on the local host:

```bash
python audit.py --mode direct \
  --host 127.0.0.1 \
  --port 27017 \
  --username admin \
  --password 'MySecretPass'
```

---

## Output Format Flags

### JSON output

```bash
python audit.py --mode docker --container my-mongo \
  --json results.json
```

The JSON document structure:
```json
{
  "schema_version": "2026-03-19",
  "tool": {"name": "mongo-stig-audit", "version": "0.1.0-draft"},
  "target": {...},
  "summary": {
    "status_counts": {"PASS": 10, "FAIL": 8, "WARN": 4, "ERROR": 2, "SKIP": 3},
    "severity_counts": {"CRITICAL": 2, "HIGH": 5, "MEDIUM": 4, "LOW": 2, "INFO": 1},
    "actionable_findings": 14,
    "risk_posture": "HIGH RISK"
  },
  "snapshot": {...},
  "results": [...]
}
```

### SARIF output (GitHub Code Scanning compatible)

```bash
python audit.py --mode docker --container my-mongo \
  --sarif results.sarif
```

Upload to GitHub Security tab:
```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

### CSV output

```bash
python audit.py --mode docker --container my-mongo \
  --csv results.csv
```

#### CSV Column Schema (21 columns)

| Column          | Description                                      |
|-----------------|--------------------------------------------------|
| Control_ID      | Check identifier (e.g., MO-AUTH-001)             |
| Title           | Human-readable check title                       |
| Severity        | CRITICAL / HIGH / MEDIUM / LOW / INFO            |
| Result          | PASS / FAIL / WARN / ERROR / SKIP                |
| Category        | Check category (Authentication, Encryption, etc.) |
| Actual          | Observed configuration value                     |
| Expected        | Expected/required value                          |
| Description     | Full check description                           |
| Rationale       | Why this control matters                         |
| CIS_Control     | CIS benchmark control ID                         |
| NIST_800_53     | NIST SP 800-53 control IDs (semicolon-separated) |
| NIST_800_171    | NIST SP 800-171 practice IDs                     |
| CMMC_Level      | CMMC 2.0 minimum level (1 or 2)                  |
| MITRE_ATTACK    | MITRE ATT&CK technique IDs                       |
| MITRE_D3FEND    | MITRE D3FEND technique IDs                       |
| Remediation     | Steps to address the finding                     |
| References      | Reference URLs (semicolon-separated)             |
| CVE_ID          | `not_scanned`, `not_applicable`, or populated CVE identifiers |
| KEV_Score       | `not_scanned`, `not_applicable`, or KEV priority indicator |
| CVE_Remediation | `not_scanned`, `not_applicable`, or CVE-specific remediation |
| Local_Path      | Real binary path when known, otherwise a scope hint |

### Evidence bundle (zip)

```bash
python audit.py --mode docker --container my-mongo \
  --bundle evidence.zip
```

Bundle contents:
- `manifest.json` — bundle metadata
- `results.json` — full findings
- `results.sarif` — SARIF rendition
- `snapshot.json` — runtime configuration snapshot
- `summary.txt` — plain-text report
- `evidence/MO-AUTH-001.json` — per-check evidence (one file per check)

### All formats at once

```bash
python audit.py --mode docker --container my-mongo \
  --username admin --password 'MySecretPass' \
  --json results.json \
  --sarif results.sarif \
  --csv results.csv \
  --bundle evidence.zip
```

---

## Interpreting Results

### Risk Posture

| Posture              | Criteria                                      |
|----------------------|-----------------------------------------------|
| HIGH RISK            | Any FAIL or ERROR results                     |
| REVIEW REQUIRED      | Any WARN results (no FAIL/ERROR)              |
| BASELINE ACCEPTABLE  | All checks PASS or SKIP                       |

### Status Meanings

| Status | Meaning                                                    |
|--------|------------------------------------------------------------|
| PASS   | Control is satisfied                                       |
| FAIL   | Control is violated — action required                      |
| WARN   | Control is partially satisfied or has a configuration concern |
| ERROR  | Check could not run (connection failure, permission issue) |
| SKIP   | Check not applicable to this mode or configuration         |

### Priority Order for Remediation

1. **CRITICAL + FAIL** — Immediate action required
2. **HIGH + FAIL** — Address within current sprint
3. **CRITICAL/HIGH + ERROR** — Fix connectivity, then re-run
4. **MEDIUM + FAIL** — Include in next security sprint
5. **WARN findings** — Review and document acceptance or remediate

---

## CI/CD Integration

### GitHub Actions

```yaml
name: MongoDB Security Audit

on:
  schedule:
    - cron: '0 6 * * 1'  # Weekly on Mondays
  push:
    branches: [main]

jobs:
  audit:
    runs-on: ubuntu-latest
    services:
      mongodb:
        image: mongo:7.0
        env:
          MONGO_INITDB_ROOT_USERNAME: admin
          MONGO_INITDB_ROOT_PASSWORD: ${{ secrets.MONGO_ROOT_PASSWORD }}
        ports:
          - 27017:27017

    steps:
      - uses: actions/checkout@v4

      - name: Clone audit tool
        run: git clone https://github.com/audit-forge/mongo-stig-audit.git

      - name: Run security audit
        run: |
          cd mongo-stig-audit
          python audit.py \
            --mode direct \
            --host localhost \
            --port 27017 \
            --username admin \
            --password ${{ secrets.MONGO_ROOT_PASSWORD }} \
            --json audit-results.json \
            --sarif audit-results.sarif \
            --skip-cve \
            --quiet

      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mongo-stig-audit/audit-results.sarif

      - name: Archive results
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: mongo-audit-results
          path: mongo-stig-audit/audit-results.json
```

### GitLab CI

```yaml
mongo-security-audit:
  stage: security
  script:
    - git clone https://github.com/audit-forge/mongo-stig-audit.git
    - cd mongo-stig-audit
    - python audit.py
        --mode direct
        --host $MONGO_HOST
        --port 27017
        --username $MONGO_AUDIT_USER
        --password $MONGO_AUDIT_PASS
        --json results.json
        --sarif results.sarif
        --skip-cve
        --quiet
  artifacts:
    when: always
    paths:
      - mongo-stig-audit/results.json
      - mongo-stig-audit/results.sarif
    reports:
      sast: mongo-stig-audit/results.sarif
```

---

## Quiet Mode

Suppress terminal output (useful for CI where only the files matter):

```bash
python audit.py --mode docker --container my-mongo \
  --json results.json --quiet
```

## Verbose Mode

Show all mongosh commands executed:

```bash
python audit.py --mode docker --container my-mongo \
  --verbose
```

## Skip CVE Scan

For faster runs when CVE scanning is not needed:

```bash
python audit.py --mode docker --container my-mongo --skip-cve
```
