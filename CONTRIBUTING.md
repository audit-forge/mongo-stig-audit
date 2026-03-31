# Contributing to mongo-stig-audit

Thank you for your interest in contributing! This document covers how to get involved.

---

## Ways to Contribute

- **Bug reports** — open a GitHub Issue with steps to reproduce
- **New checks** — implement additional CIS/NIST controls (see below)
- **Framework mappings** — improve NIST/CMMC/MITRE coverage
- **Documentation** — clarify usage, add examples
- **Test coverage** — add test cases for edge conditions
- **Replica set / sharded cluster** — topology-aware checks

---

## Development Setup

```bash
git clone https://github.com/audit-forge/mongo-stig-audit.git
cd mongo-stig-audit
python -m pytest test/ -v
```

No dependencies beyond Python 3.10+ standard library.

---

## Code Style

- Python 3.9+ compatible — no walrus operators, no 3.10+ match statements
- Follow existing patterns in `checks/` — each checker is a class inheriting `BaseChecker`
- Use `list[CheckResult]` return types (not `List[CheckResult]`)
- Prefer explicit over clever — this is audit tooling, clarity matters more than brevity
- Run `python -m py_compile <file>` to catch syntax errors before committing

---

## Adding a New Check

1. Open the relevant checker module in `checks/` (or create a new one)
2. Add a new method following the existing pattern:

```python
def _check_my_control(self, opts: dict) -> CheckResult:
    cmd = "db.adminCommand({getCmdLineOpts: 1})"

    if not opts:
        return CheckResult(
            check_id="MO-XYZ-001",
            title="Descriptive title",
            status=Status.ERROR,
            severity=Severity.HIGH,
            # ... other fields
        )

    # Your check logic
    value = opts.get("parsed", {}).get("section", {}).get("key", "")
    status = Status.PASS if value == "expected" else Status.FAIL

    return CheckResult(
        check_id="MO-XYZ-001",
        title="Descriptive title",
        status=status,
        severity=Severity.HIGH,
        benchmark_control_id="X.Y",
        cis_id="draft-X.Y",
        fedramp_control="AC-6",
        nist_800_53_controls=["AC-6"],
        description="What this checks and why it matters.",
        rationale="Why this control reduces risk.",
        actual=str(value),
        expected="expected value",
        remediation="Steps to fix the finding.",
        evidence_type="runtime-config",
        evidence=[self.evidence("getCmdLineOpts.parsed.section.key", value, cmd)],
        references=["https://www.mongodb.com/docs/..."],
        category="Authentication",  # one of: Authentication, Encryption, Network, Authorization, Logging, Container
    )
```

3. Add the check to your checker's `run()` method
4. Add framework mappings in `mappings/frameworks.py` for your new `check_id`
5. Add a test case in `test/test_checks.py` using `FakeRunner`
6. Update the coverage section in the README

---

## Using FakeRunner in Tests

The test suite uses `FakeRunner` to mock MongoDB output without a live instance:

```python
from test.test_checks import FakeRunner
from checks.auth_checks import MongoAuthChecker

runner = FakeRunner(
    cmd_line_opts={
        "parsed": {
            "security": {"authorization": "enabled"}
        },
        "argv": ["mongod", "--config", "/etc/mongod.conf"],
    }
)
checker = MongoAuthChecker(runner)
results = checker.run()
assert results[0].status == Status.PASS
```

See `test/test_checks.py` for the full `FakeRunner` implementation and existing test patterns.

---

## Adding Framework Mappings

All framework mappings are in `mappings/frameworks.py`. The `enrich_all()` function applies them automatically to every `CheckResult`.

To add or update a mapping:

```python
# In mappings/frameworks.py, find the FRAMEWORK_MAP dict
"MO-XYZ-001": {
    "nist_800_171": ["3.1.1", "3.13.8"],
    "cmmc_level": 2,
    "mitre_attack": ["T1040", "T1078"],
    "mitre_d3fend": ["D3-ET", "D3-NI"],
},
```

---

## MongoDB-specific Check Guidance

### Getting configuration values

All MongoDB configuration is available via `getCmdLineOpts`:

```python
opts = self.runner.get_cmd_line_opts()
parsed = opts.get("parsed", {})
argv = opts.get("argv", [])

# Access nested config
tls_mode = parsed.get("net", {}).get("tls", {}).get("mode", "")
auth = parsed.get("security", {}).get("authorization", "")
```

### Getting user and role data

```python
users = self.runner.get_users()  # db.getUsers({showCredentials: true})
roles = self.runner.get_roles()  # db.getRoles({showBuiltinRoles: false})
```

### Handling connection failures

When `get_cmd_line_opts()` returns `{}` (empty dict), it means the connection failed. Always handle this case by returning `Status.ERROR`:

```python
if not opts:
    return CheckResult(check_id="MO-XYZ-001", status=Status.ERROR, ...)
```

---

## Testing Requirements

All PRs must pass the test suite:

```bash
python -m pytest test/ -v
```

For new checks, include at least one test case demonstrating:
- A PASS result when the control is satisfied
- A FAIL or WARN result when it is not

The test suite uses a `FakeRunner` mock — do not add tests that require a live MongoDB instance in the unit test suite.

---

## Pull Request Process

1. Fork the repo and create a branch: `git checkout -b feature/my-check`
2. Make your changes with clear, focused commits
3. Ensure `python -m pytest test/ -v` passes
4. Ensure `python -m py_compile audit.py checks/*.py` has no errors
5. Open a PR with a clear description of what you changed and why
6. Reference any relevant CIS/NIST control IDs in the PR description

---

## Benchmark Accuracy

This tool implements controls from the CIS MongoDB Container Benchmark (community draft) and NIST frameworks. If you believe a control implementation is incorrect:

- Cite the specific benchmark version and section
- Describe the correct expected behavior
- Include a reference to the official source

**Note:** CIS benchmarks are copyrighted by Center for Internet Security. Contributions must implement controls independently — do not reproduce benchmark text verbatim.

---

## Security Issues

If you discover a security vulnerability in this tool itself (not in MongoDB), please review SECURITY.md and report to security@audit-forge.io rather than opening a public GitHub Issue.

---

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
