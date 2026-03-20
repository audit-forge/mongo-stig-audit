# CVE Scanning in mongo-stig-audit

mongo-stig-audit includes optional CVE and Known Exploited Vulnerability (KEV) scanning against the detected MongoDB version.

---

## How It Works

The CVE scanning process runs after all compliance checks:

1. **Version detection** — queries `db.version()` via mongosh to get the running MongoDB version (e.g., `7.0.5`)
2. **NVD API query** — searches NIST National Vulnerability Database API v2 for CVEs matching `mongodb <version>`
3. **Product filtering** — filters results to only include CVEs that mention "mongodb" in the description
4. **KEV catalog lookup** — checks each CVE ID against the CISA Known Exploited Vulnerabilities catalog
5. **Severity calculation** — assigns CRITICAL/HIGH/MEDIUM based on CVSS score and KEV membership
6. **Result generation** — produces a `MO-VER-001` CheckResult appended to the findings

---

## Version Detection

The tool uses `db.version()` via mongosh to detect the MongoDB version:

```javascript
db.version()
// Returns: "7.0.5"
```

This works across all three runner modes:
- `--mode docker` — runs via `docker exec <container> mongosh`
- `--mode kubectl` — runs via `kubectl exec <pod>`
- `--mode direct` — runs via `mongosh` directly

If version detection fails (connection error, mongosh not installed), the CVE scan is skipped with a message: `[cve] Could not detect version, skipping CVE scan`

---

## NVD API v2

CVE data is fetched from the NIST NVD REST API v2:

**Endpoint:** `https://services.nvd.nist.gov/rest/json/cves/2.0`

**Query:** Keyword search for `mongodb <version>` with product name filtering.

**Rate limits:**
- Without API key: 5 requests per 30 seconds (tool automatically sleeps 6 seconds between requests)
- With API key: 50 requests per 30 seconds

### Setting NVD_API_KEY

```bash
export NVD_API_KEY=your-nvd-api-key-here
python audit.py --mode docker --container my-mongo
```

Register for a free API key at: https://nvd.nist.gov/developers/request-an-api-key

---

## CISA KEV Catalog

The CISA Known Exploited Vulnerabilities catalog is downloaded from:

`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

CVE IDs from the NVD query are cross-referenced with this catalog. KEV entries indicate vulnerabilities actively exploited in the wild with federal agency remediation deadlines.

A KEV hit automatically elevates the finding to **CRITICAL** severity regardless of CVSS score.

---

## Cache Location and TTL

All CVE and KEV data is cached locally to avoid repeated API calls:

| File | Contents | TTL |
|------|----------|-----|
| `data/cve_cache.json` | NVD CVE results keyed by `product:version` | 24 hours |
| `data/kev_cache.json` | Full CISA KEV catalog | 24 hours |

The `data/` directory is created automatically in the same directory as `audit.py`.

To force a fresh fetch, delete the cache files:
```bash
rm data/cve_cache.json data/kev_cache.json
```

### Cache format (cve_cache.json)

```json
{
  "mongodb:7.0.5": {
    "cached_at": "2026-03-19T10:00:00+00:00",
    "data": [
      {
        "cve_id": "CVE-2024-XXXXX",
        "description": "...",
        "cvss_score": 7.5,
        "published": "2024-01-15T00:00:00.000"
      }
    ]
  }
}
```

---

## Severity Calculation

| Condition | Severity |
|-----------|----------|
| CISA KEV hit (any CVSS) | CRITICAL |
| CVSS >= 9.0 | CRITICAL |
| CVSS >= 7.0 | HIGH |
| CVSS < 7.0 | MEDIUM |
| No CVEs found | INFO (PASS status) |

---

## Skipping CVE Scan

Use `--skip-cve` for compliance-only runs or environments without internet access:

```bash
python audit.py --mode docker --container my-mongo --skip-cve
```

This skips both the NVD API call and KEV catalog download, making the audit faster and suitable for air-gapped environments.

---

## Offline Usage

For environments without internet access:

1. Pre-populate the cache files on a connected host
2. Copy `data/cve_cache.json` and `data/kev_cache.json` to the audit host
3. Run the audit — cache files will be used if within the 24-hour TTL

If the network request fails and a (potentially expired) cache file exists, the tool will use the stale cache and print a warning:
```
[cve] NVD API error for mongodb 7.0.5: <error>
```

To use only the cache without network requests, use `--skip-cve` and handle CVE lookup separately.

---

## Output

CVE findings appear as check `MO-VER-001` in all output formats:

### Terminal

```
[FAIL] MO-VER-001 (-) MongoDB version 7.0.5 — CVE/KEV vulnerability scan
  Severity: HIGH | Category: vulnerability-management
  Actual: version=7.0.5, cves=3, kev_hits=0
  Expected: No CVEs for MongoDB 7.0.5
  Remediation: Upgrade MongoDB to a patched version. ...
```

### JSON

```json
{
  "check_id": "MO-VER-001",
  "status": "FAIL",
  "severity": "HIGH",
  "cve_ids": ["CVE-2024-XXXXX", "CVE-2024-YYYYY"],
  "kev_score": "",
  "local_path": "/usr/bin/mongod"
}
```

### CSV

The `CVE_ID`, `KEV_Score`, `CVE_Remediation`, and `Local_Path` columns are populated for `MO-VER-001`.

---

## NVD API Errors

Common errors and handling:

| Error | Cause | Action |
|-------|-------|--------|
| HTTP 403 | Rate limited without API key | Set `NVD_API_KEY` or use `--skip-cve` |
| HTTP 404 | API endpoint changed | Update tool |
| Connection timeout | Network issue or firewall | Use `--skip-cve` or pre-populate cache |
| JSON decode error | Malformed API response | Retry or use `--skip-cve` |

All errors fall back to cached data if available, or return an empty CVE list (PASS result) if no cache exists.
