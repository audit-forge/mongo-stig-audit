# Mongo Current State

Last updated: 2026-03-27

## Status

**UNFINISHED / REBUILD ZONE**

This repo is not closed out and should not be treated as release-ready.
Keep it private until the remaining validation and cleanup work is complete.

## What is true right now

- The repo has meaningful implementation work
- Legacy `mongo` vs `mongosh` compatibility work was started
- Redis-style supporting docs were drafted
- Baseline and older-version testing history exists
- The repo still contains mixed historical notes, generated artifacts, and incomplete validation state

## Release blockers

- Hardened validation needs a clean, current pass and documentation
- Direct / kubectl coverage is still incomplete
- README / benchmark / supporting docs need one final consistency pass after validation is complete
- Historical testing notes need to stay clearly separated from current status

## Cleanup rules

- Generated files belong in local ignored output only; do not treat them as source
- Historical notes/reports should be read as reference, not current truth
- `CURRENT_STATE.md` is the canonical quick-read file for this repo until a formal v1.0 boundary file exists

## Next recommended step

1. Re-run the current intended validation matrix
2. Confirm what source/docs still matter
3. Write a frozen v1.0 boundary or explicit blocker summary
4. Only then decide whether to keep iterating or park it cleanly
