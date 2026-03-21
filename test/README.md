# mongo-stig-audit test plan

Planned fixtures:
- baseline MongoDB container
- hardened MongoDB container
- vulnerable / older-version MongoDB container
- optional Kubernetes pod fixture
- optional direct-connect fixture

Planned validation:
- auth enabled vs disabled
- admin/bootstrap user posture
- TLS required vs plaintext
- bind/network exposure
- audit/system logging settings
- RBAC / least-privilege controls
- container hardening checks (non-root, read-only rootfs, caps drop, limits)
- shell compatibility (`mongo` vs `mongosh`)
- output generation (JSON, SARIF, CSV, evidence bundle)

Recommended version matrix before public release:
- `mongo:4.0.0` — legacy shell / older behavior
- `mongo:5.0.0` — transitional supported version
- `mongo:6.0.0` — first generation where `mongosh` becomes expected
- `mongo:latest` (currently 8.x) — current behavior baseline

Suggested validation commands:

```bash
# Unit tests
python3 -m unittest discover -s test -p 'test_*.py'

# Baseline fixture
python3 audit.py --mode docker --container mongo-baseline \
  --json output/baseline.json \
  --sarif output/baseline.sarif \
  --csv output/baseline.csv \
  --bundle output/baseline-bundle.zip

# Older-version compatibility check
python3 audit.py --mode docker --container mongo40 \
  --json output/mongo40.json \
  --sarif output/mongo40.sarif \
  --csv output/mongo40.csv \
  --bundle output/mongo40-bundle.zip

# Hardened fixture
python3 audit.py --mode docker --container mongo-hardened \
  --username audituser --password 'REDACTED' --auth-db admin \
  --tls \
  --json output/hardened.json \
  --sarif output/hardened.sarif \
  --csv output/hardened.csv \
  --bundle output/hardened-bundle.zip
```

Do not treat the repo as public-ready until these runs are completed and documented.
