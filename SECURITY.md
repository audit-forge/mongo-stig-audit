# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in mongo-stig-audit itself (not in MongoDB), please report it responsibly.

**Do not open a public GitHub Issue for security vulnerabilities.**

### How to Report

Send an email to: **security@audit-forge.io**

Include in your report:
- A description of the vulnerability class (e.g., command injection, path traversal)
- Steps to reproduce the issue
- The potential impact
- Any suggested mitigations (optional)

**Do not include exploit code or active attack payloads in the initial report.**

### Response Timeline

- We will acknowledge receipt within 48 hours
- We will provide an initial assessment within 5 business days
- We will coordinate a disclosure timeline with the reporter

### Scope

Security issues in scope include:
- Command injection vulnerabilities in the runner (docker exec, kubectl exec paths)
- Path traversal in cache or output file handling
- Information disclosure in log/output files
- Credential exposure in error messages or log output

Out of scope:
- Vulnerabilities in MongoDB itself (report to MongoDB: https://www.mongodb.com/security)
- Vulnerabilities in Docker or Kubernetes (report to their respective security teams)
- Findings from running this tool against a deliberately misconfigured instance

### Disclosure Policy

We follow coordinated vulnerability disclosure. Security fixes will be released as patch versions. We will credit reporters in the release notes unless they prefer anonymity.

## Security Practices for Users

When running mongo-stig-audit in your environment:

1. **Credential handling**: Avoid passing `--password` on the command line in shared environments — the password may appear in process listings. Use environment variables or prompt-based auth where possible.

2. **Output file permissions**: JSON, SARIF, and bundle output files may contain sensitive configuration details. Restrict file permissions appropriately: `chmod 600 results.json`

3. **Cache files**: The `data/` directory contains cached CVE and KEV data. This data is not sensitive but should be excluded from version control (`.gitignore` handles this).

4. **Audit account privileges**: The MongoDB account used for auditing should have read-only access to administrative commands. A dedicated audit role with `clusterMonitor` and `readAnyDatabase` is sufficient for most checks.

5. **Network exposure**: Run this tool from a trusted host with direct access to the MongoDB instance. Do not expose audit output over untrusted networks without encryption.
