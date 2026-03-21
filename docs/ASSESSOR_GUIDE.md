# Assessor Guide — mongo-stig-audit

## Intended Use

This project is intended to support security reviewers, compliance engineers, and internal audit teams assessing MongoDB deployed in containerized environments.

## Assessment Model

Use the benchmark and scanner together:

1. Read the benchmark control language
2. Identify which controls are automatable versus manual-review only
3. Run the scanner for automatable checks
4. Review raw evidence and findings
5. Complete manual-review controls separately

## Evidence Expectations

For each finding, preserve:
- target metadata
- timestamp of execution
- benchmark control ID
- actual state observed
- expected state
- remediation guidance
- reference source(s)

## Profiles

- **Level 1**: baseline production controls with low-to-moderate operational impact
- **Level 2**: defense-in-depth controls suitable for sensitive and regulated environments

## MongoDB-Specific Review Notes

- Shell/runtime behavior differs across MongoDB generations; preserve the detected shell (`mongo` vs `mongosh`) and version context when reviewing evidence.
- Authentication-related findings should be interpreted carefully on fresh bootstrap containers that intentionally start before users are provisioned.
- Some controls remain more useful as assessor-reviewed controls than as pure automation, especially where deployment intent matters.

## Current Limitation

The project is functional, but it is still a draft benchmark effort rather than a final benchmark release. Treat results as credible working assessment output that still needs reviewer judgment, especially for manual-review controls, version-compatibility edge cases, and future Wiz/policy integrations.
