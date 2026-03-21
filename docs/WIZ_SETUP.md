# Using mongo-stig-audit with Wiz

This document explains the **Wiz-facing workflow** for `mongo-stig-audit`.

It is intentionally explicit about current capability:

- `mongo-stig-audit` currently produces **JSON**, **SARIF**, and **evidence bundles**
- the repo does **not yet include a first-class native Wiz push/uploader flow**
- today, the realistic Wiz workflow is to generate evidence artifacts and integrate them through your existing Wiz operating process

So today, the practical Wiz workflow is:
1. run the MongoDB benchmark
2. generate artifacts
3. use those artifacts in your Wiz workflow/process
4. optionally evolve this repo later into a full Custom Control or API integration

## Current supported Wiz-oriented outputs

### 1) SARIF (`--sarif`)
Use this for platforms and workflows that consume SARIF or forward SARIF into downstream security tooling.

### 2) JSON (`--json`)
Use this as the canonical raw findings document for internal transformations or later API integrations.

### 3) Evidence bundle (`--bundle`)
Use this for review packs, regulated evidence collection, and human validation alongside Wiz records.

## Recommended current workflow with Wiz

### Step 1 — run the MongoDB benchmark

```bash
mkdir -p output
python3 audit.py --mode docker --container mongo \
  --json output/results.json \
  --sarif output/results.sarif \
  --bundle output/audit-bundle.zip
```

### Step 2 — decide your Wiz operating pattern

#### Pattern A — findings/evidence companion workflow
Use `mongo-stig-audit` as the benchmark engine and keep Wiz as the risk-management / triage / governance layer.

In this pattern:
- `results.json` is your source-of-truth output
- `results.sarif` is your structured interchange artifact
- `audit-bundle.zip` is your reviewer/evidence package
- Wiz tracks the affected resource/risk context through your existing internal process

This is the safest current recommendation because it matches the repo’s actual capabilities.

#### Pattern B — future Custom Control / policy workflow
Use the MongoDB benchmark controls as the seed for a future Wiz Custom Control implementation.

This is **not fully productized in this repo yet**.

## What to store alongside Wiz records

For each assessment run, preserve:
- target name / resource identifier
- execution timestamp
- `results.json`
- `results.sarif`
- `audit-bundle.zip`
- benchmark version used
- reviewer/runner identity

## Important limitation

If you need an immediate, first-class **native Wiz upload/push script**, that still needs to be implemented for MongoDB.

Today’s Mongo repo is ready for:
- benchmark execution
- machine-readable output
- SARIF generation
- evidence packaging

It is **not yet ready to claim built-in Wiz API push support**.

## Related docs

- `README.md`
- `docs/RUN_BENCHMARK.md`
- `docs/ASSESSOR_GUIDE.md`
- `docs/EVIDENCE_MODEL.md`
