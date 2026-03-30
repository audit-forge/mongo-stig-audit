# mongo-stig-audit

![CI](https://github.com/audit-forge/mongo-stig-audit/actions/workflows/test.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-green)

**Draft MongoDB container security audit tool for regulated environments.**

Performs 30 automated security checks against MongoDB instances running in Docker containers, Kubernetes pods, or directly on a host. Maps findings to CIS MongoDB Container Benchmark v1.0, NIST SP 800-53, NIST SP 800-171, CMMC 2.0, and MITRE ATT&CK/D3FEND.

> **Disclaimer:** This is a community tool implementing a community-created benchmark. It is not an official CIS publication or MongoDB Inc. product. Results should be reviewed by a qualified security professional before use in compliance reporting.

---

## What It Does

- Runs 30 security checks across 7 categories (Authentication, Encryption, Network, Authorization, Logging, Container, Version)
- Connects to MongoDB via `mongosh` or legacy `mongo` shell depending on what the target runtime provides (docker exec, kubectl exec, or direct)
- Collects evidence from `getCmdLineOpts`, `getUsers`, `getRoles`, and container runtime inspection
- Scans for known CVEs via NVD API v2 and CISA Known Exploited Vulnerabilities (KEV) catalog
- Outputs: terminal report, JSON, SARIF 2.1.0, CSV, and evidence bundle (zip)
- Maps every finding to NIST 800-53, NIST 800-171, CMMC 2.0, FedRAMP, and MITRE ATT&CK

---

## Requirements

- Python 3.10+
- `mongosh` or legacy `mongo` shell installed in the container or on the host
- Docker (for `--mode docker`) or kubectl (for `--mode kubectl`)
- No Python package dependencies — uses standard library only

---

## Installation

```bash
git clone https://github.com/audit-forge/mongo-stig-audit.git
cd mongo-stig-audit
python audit.py --help
```

---

## Usage

### Docker mode

```bash
python audit.py --mode docker --container my-mongo
```

### Docker mode with authentication

```bash
python audit.py --mode docker --container my-mongo \
  --username admin --password secret --auth-db admin
```

### Kubernetes mode

```bash
python audit.py --mode kubectl --pod mongo-pod-abc123 --namespace mongodb
```

### Direct mode (local `mongosh` or legacy `mongo`)

```bash
python audit.py --mode direct --host localhost --port 27017 \
  --username admin --password secret
```

### With TLS

```bash
python audit.py --mode docker --container my-mongo \
  --username admin --password secret --tls
```

> **TLS note:** `--tls` adds `?tls=true` to the connection URI and relies on
> mongosh validating the server certificate against the container's system trust
> store. For self-signed or private CA certificates, install the CA into the
> container first (`update-ca-certificates`) before running the audit. Passwords
> containing special characters (`@`, `#`, `!`, etc.) are handled automatically.

### All output formats

```bash
python audit.py --mode docker --container my-mongo \
  --username admin --password secret \
  --json results.json \
  --sarif results.sarif \
  --csv results.csv \
  --bundle evidence.zip
```

### Compliance-only (skip CVE scan)

```bash
python audit.py --mode docker --container my-mongo --skip-cve
```

---

## Check Categories

| Category       | Check IDs             | Controls Checked                                          |
|----------------|-----------------------|-----------------------------------------------------------|
| Authentication | MO-AUTH-001 to 005    | auth enabled, SCRAM-SHA-256, keyFile/x509, admin secured  |
| Encryption     | MO-ENC-001 to 005     | TLS required, replication TLS, cipher suites, CA file, at-rest |
| Network        | MO-NET-001 to 005     | bindIp, default port, HTTP interface, REST API, compression |
| Authorization  | MO-AUTHZ-001 to 004   | least privilege, app account roles, custom roles, userAdmin |
| Logging        | MO-LOG-001 to 004     | audit logging, systemLog, verbosity, log rotation         |
| Container      | MO-CONT-001 to 006    | non-root, no privileged, capabilities, read-only FS, limits, namespaces |
| Version/CVE    | MO-VER-001            | CVE scan via NVD API + CISA KEV catalog                   |

---

## Compliance Mapping

| Control Family | NIST 800-53     | NIST 800-171        | CMMC 2.0   | MITRE ATT&CK           |
|----------------|-----------------|---------------------|------------|------------------------|
| Authentication | IA-2, IA-5, AC-6 | 3.5.1, 3.5.2, 3.5.3 | L1/L2      | T1078, T1110           |
| Encryption     | SC-8, SC-13, SC-28 | 3.13.8, 3.13.10, 3.13.16 | L2    | T1040, T1557           |
| Network        | SC-7            | 3.13.1, 3.13.5      | L1         | T1133, T1190           |
| Authorization  | AC-3, AC-6      | 3.1.1, 3.1.2, 3.1.5 | L1         | T1078, T1068           |
| Logging        | AU-2, AU-3, AU-12 | 3.3.1, 3.3.2       | L2         | T1562.001              |
| Container      | AC-6, CM-7, SC-4 | 3.1.5, 3.4.6        | L2         | T1611, T1068           |
| CVE/Version    | SI-2, RA-5      | 3.14.1, 3.14.6      | L2         | T1190, T1203           |

---

## Output Formats

### Terminal report (default)

Human-readable tabular output showing executive summary, top findings, and per-check details including remediation steps.

### JSON (`--json results.json`)

Complete findings document including all check results, target metadata, runtime snapshot, and summary statistics.

### SARIF (`--sarif results.sarif`)

SARIF 2.1.0 format compatible with GitHub Code Scanning, GitLab SAST, and other security tooling. Includes rule definitions with NIST/FedRAMP tags.

### CSV (`--csv results.csv`)

21-column spreadsheet with all findings and framework mappings. Suitable for import into GRC tools, Excel, or Google Sheets.

### Evidence bundle (`--bundle evidence.zip`)

ZIP archive containing: manifest.json, results.json, results.sarif, snapshot.json, summary.txt, and per-check evidence JSON files.

---

## CVE Scanning

The tool queries NVD API v2 for CVEs matching the detected MongoDB version and cross-references with the CISA Known Exploited Vulnerabilities (KEV) catalog.

Results are cached in `data/` for 24 hours to avoid repeated API calls.

```bash
# Set NVD API key for higher rate limits (optional)
export NVD_API_KEY=your-key-here

# Skip CVE scan for faster compliance-only runs
python audit.py --mode docker --container my-mongo --skip-cve
```

See `docs/CVE_SCANNING.md` for detailed documentation.

---

## CI/CD Integration

```yaml
# GitHub Actions example
- name: Run MongoDB security audit
  run: |
    python audit.py \
      --mode docker \
      --container ${{ env.MONGO_CONTAINER }} \
      --username ${{ secrets.MONGO_AUDIT_USER }} \
      --password ${{ secrets.MONGO_AUDIT_PASS }} \
      --json audit-results.json \
      --sarif audit-results.sarif \
      --skip-cve \
      --quiet

- name: Upload SARIF to GitHub Security tab
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: audit-results.sarif
```

---

## Project Structure

```
mongo-stig-audit/
├── audit.py              # Main entry point and CLI
├── runner.py             # MongoRunner (docker/kubectl/direct modes)
├── checks/               # Individual check modules
│   ├── auth_checks.py    # MO-AUTH-001 to 005
│   ├── encryption_checks.py  # MO-ENC-001 to 005
│   ├── network_checks.py # MO-NET-001 to 005
│   ├── authz_checks.py   # MO-AUTHZ-001 to 004
│   ├── logging_checks.py # MO-LOG-001 to 004
│   ├── container_checks.py   # MO-CONT-001 to 006
│   └── cve_scanner.py    # MO-VER-001 (NVD + KEV)
├── mappings/
│   └── frameworks.py     # NIST 800-171, CMMC, MITRE mappings
├── output/
│   ├── report.py         # Terminal report renderer
│   ├── sarif.py          # SARIF 2.1.0 output
│   └── bundle.py         # Evidence zip bundle
├── benchmarks/
│   └── CIS_MongoDB_Container_Benchmark_v1.0.md
├── docs/
│   ├── METHODOLOGY.md
│   ├── ASSESSOR_GUIDE.md
│   ├── EVIDENCE_MODEL.md
│   ├── RUN_BENCHMARK.md
│   ├── CVE_SCANNING.md
│   └── WIZ_SETUP.md
└── test/
    └── test_checks.py
```

---

## Supported version note

The runner now attempts to detect and use either:
- `mongo` for older MongoDB images / environments
- `mongosh` for newer MongoDB images / environments

Public release should remain blocked until this support is re-validated across the planned version matrix (4.x / 5.x / 6.x / current latest).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add checks, improve mappings, and submit pull requests.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting. Report security issues to security@audit-forge.io.

## License

Apache License 2.0. See [LICENSE](LICENSE).
