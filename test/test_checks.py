"""Comprehensive tests for mongo-stig-audit.

Tests cover:
  - Status and Severity enums
  - CheckResult dataclass and to_dict()
  - Framework enrich() and enrich_all()
  - FRAMEWORK_MAP completeness
  - ALL_CHECKERS list
  - CVE scanner cve_to_check_result()
  - Container checker (docker/kubectl/direct modes)
  - Output modules (SARIF, bundle)
  - MongoRunner connection string builder
"""
import io
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from checks.base import CheckResult, Severity, Status
from checks import ALL_CHECKERS
from checks.container_checks import MongoContainerChecker
from mappings.frameworks import FRAMEWORK_MAP, enrich, enrich_all
from output.sarif import build_sarif
from output.bundle import build_bundle


# ---------------------------------------------------------------------------
# Enum and dataclass tests
# ---------------------------------------------------------------------------

class TestStatusEnum(unittest.TestCase):
    def test_all_values(self):
        values = {s.value for s in Status}
        self.assertEqual(values, {"PASS", "FAIL", "WARN", "SKIP", "ERROR"})

    def test_equality(self):
        self.assertEqual(Status.PASS, Status.PASS)
        self.assertNotEqual(Status.PASS, Status.FAIL)


class TestSeverityEnum(unittest.TestCase):
    def test_all_values(self):
        values = {s.value for s in Severity}
        self.assertEqual(values, {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})


class TestCheckResultDataclass(unittest.TestCase):
    def _make_result(self, **kwargs):
        defaults = dict(
            check_id="MO-AUTH-001",
            title="Test check",
            status=Status.PASS,
            severity=Severity.HIGH,
        )
        defaults.update(kwargs)
        return CheckResult(**defaults)

    def test_basic_creation(self):
        r = self._make_result()
        self.assertEqual("MO-AUTH-001", r.check_id)
        self.assertEqual(Status.PASS, r.status)
        self.assertEqual(Severity.HIGH, r.severity)

    def test_defaults(self):
        r = self._make_result()
        self.assertIsNone(r.benchmark_control_id)
        self.assertEqual([], r.nist_800_53_controls)
        self.assertEqual([], r.nist_800_171)
        self.assertIsNone(r.cmmc_level)
        self.assertEqual([], r.mitre_attack)
        self.assertEqual([], r.mitre_d3fend)
        self.assertEqual("", r.description)
        self.assertEqual("", r.actual)
        self.assertEqual("runtime-config", r.evidence_type)
        self.assertEqual([], r.evidence)
        self.assertEqual([], r.cve_ids)
        self.assertEqual("", r.kev_score)
        self.assertEqual("", r.local_path)

    def test_to_dict_keys(self):
        r = self._make_result(
            benchmark_control_id="2.1",
            nist_800_53_controls=["IA-2"],
            fedramp_control="IA-2",
            description="Test description",
            actual="found=x",
            expected="expected=y",
            remediation="Fix it",
            references=["https://example.com"],
            category="Authentication",
            evidence=[{"source": "cfg", "value": "x"}],
            rationale="Because reasons",
            cve_ids=["CVE-2024-0001"],
            kev_score="HIGH_PRIORITY",
            cve_remediation="Upgrade ASAP",
            local_path="/usr/bin/mongod",
        )
        d = r.to_dict()
        for key in (
            "check_id", "title", "status", "severity",
            "benchmark_control_id", "cis_id", "fedramp_control",
            "nist_800_53_controls", "nist_800_171", "cmmc_level",
            "mitre_attack", "mitre_d3fend",
            "description", "rationale", "actual", "expected",
            "remediation", "references", "category",
            "evidence_type", "evidence",
            "cve_ids", "kev_score", "cve_remediation", "local_path",
        ):
            self.assertIn(key, d, f"Missing key: {key}")

    def test_to_dict_serializes_enums(self):
        r = self._make_result()
        d = r.to_dict()
        self.assertEqual("PASS", d["status"])
        self.assertEqual("HIGH", d["severity"])

    def test_mutable_defaults_isolated(self):
        r1 = self._make_result()
        r2 = self._make_result()
        r1.nist_800_53_controls.append("AC-3")
        self.assertEqual([], r2.nist_800_53_controls)


# ---------------------------------------------------------------------------
# Framework mapping tests
# ---------------------------------------------------------------------------

class TestFrameworkEnrich(unittest.TestCase):
    def _make_result(self, check_id="MO-AUTH-001"):
        return CheckResult(
            check_id=check_id,
            title="Test",
            status=Status.PASS,
            severity=Severity.INFO,
        )

    def test_enrich_fills_empty_fields(self):
        r = self._make_result("MO-AUTH-001")
        enrich(r)
        self.assertNotEqual([], r.nist_800_171, "nist_800_171 should be populated")
        self.assertIsNotNone(r.cmmc_level, "cmmc_level should be set")
        self.assertNotEqual([], r.mitre_attack, "mitre_attack should be populated")
        self.assertNotEqual([], r.mitre_d3fend, "mitre_d3fend should be populated")

    def test_enrich_does_not_overwrite_existing_values(self):
        r = self._make_result("MO-AUTH-001")
        r.nist_800_171 = ["3.99.99"]
        r.cmmc_level = 99
        enrich(r)
        self.assertEqual(["3.99.99"], r.nist_800_171, "should not overwrite existing nist_800_171")
        self.assertEqual(99, r.cmmc_level, "should not overwrite existing cmmc_level")

    def test_enrich_unknown_check_id_is_noop(self):
        r = self._make_result("XX-UNKNOWN-999")
        enrich(r)
        self.assertEqual([], r.nist_800_171)
        self.assertIsNone(r.cmmc_level)

    def test_enrich_all_returns_same_list(self):
        results = [self._make_result("MO-AUTH-001"), self._make_result("MO-ENC-001")]
        returned = enrich_all(results)
        self.assertIs(results, returned)

    def test_enrich_all_enriches_all_items(self):
        results = [
            self._make_result("MO-AUTH-001"),
            self._make_result("MO-NET-001"),
            self._make_result("MO-CONT-001"),
        ]
        enrich_all(results)
        for r in results:
            self.assertNotEqual([], r.nist_800_171, f"{r.check_id} not enriched")


class TestFrameworkMapCompleteness(unittest.TestCase):
    _EXPECTED_IDS = [
        # Authentication
        "MO-AUTH-001", "MO-AUTH-002", "MO-AUTH-003", "MO-AUTH-004", "MO-AUTH-005",
        # Encryption
        "MO-ENC-001", "MO-ENC-002", "MO-ENC-003", "MO-ENC-004", "MO-ENC-005",
        # Network
        "MO-NET-001", "MO-NET-002", "MO-NET-003", "MO-NET-004", "MO-NET-005",
        # Authorization
        "MO-AUTHZ-001", "MO-AUTHZ-002", "MO-AUTHZ-003", "MO-AUTHZ-004",
        # Logging
        "MO-LOG-001", "MO-LOG-002", "MO-LOG-003", "MO-LOG-004",
        # Container
        "MO-CONT-001", "MO-CONT-002", "MO-CONT-003",
        "MO-CONT-004", "MO-CONT-005", "MO-CONT-006",
        # Version
        "MO-VER-001",
    ]

    def test_all_expected_ids_in_framework_map(self):
        for check_id in self._EXPECTED_IDS:
            self.assertIn(check_id, FRAMEWORK_MAP, f"Missing from FRAMEWORK_MAP: {check_id}")

    def test_each_entry_has_required_keys(self):
        for check_id, data in FRAMEWORK_MAP.items():
            for key in ("nist_800_171", "cmmc_level", "mitre_attack", "mitre_d3fend"):
                self.assertIn(key, data, f"FRAMEWORK_MAP[{check_id!r}] missing key {key!r}")

    def test_cmmc_levels_are_valid(self):
        for check_id, data in FRAMEWORK_MAP.items():
            level = data.get("cmmc_level")
            self.assertIn(level, (1, 2, 3, None), f"{check_id}: invalid cmmc_level={level!r}")


# ---------------------------------------------------------------------------
# ALL_CHECKERS list
# ---------------------------------------------------------------------------

class TestAllCheckers(unittest.TestCase):
    def test_six_checkers_loaded(self):
        self.assertEqual(6, len(ALL_CHECKERS), f"Expected 6 checkers, got {len(ALL_CHECKERS)}")

    def test_all_have_run_method(self):
        for cls in ALL_CHECKERS:
            self.assertTrue(callable(getattr(cls, "run", None)), f"{cls} missing run()")


# ---------------------------------------------------------------------------
# CVE scanner tests
# ---------------------------------------------------------------------------

class TestCveScanner(unittest.TestCase):
    def test_empty_cves_returns_pass(self):
        from checks.cve_scanner import cve_to_check_result
        result = cve_to_check_result([], {}, "mongodb", "7.0.5", "/usr/bin/mongod")
        self.assertEqual(Status.PASS, result.status)
        self.assertEqual(Severity.INFO, result.severity)
        self.assertEqual("MO-VER-001", result.check_id)
        self.assertEqual("/usr/bin/mongod", result.local_path)
        self.assertEqual([], result.cve_ids)

    def test_cves_without_kev_returns_fail(self):
        from checks.cve_scanner import cve_to_check_result
        cves = [
            {"cve_id": "CVE-2024-0001", "description": "mongodb vulnerability", "cvss_score": 7.5, "published": ""},
            {"cve_id": "CVE-2024-0002", "description": "mongodb vulnerability", "cvss_score": 6.0, "published": ""},
        ]
        result = cve_to_check_result(cves, {}, "mongodb", "7.0.5", "/usr/bin/mongod")
        self.assertEqual(Status.FAIL, result.status)
        self.assertEqual(Severity.HIGH, result.severity)
        self.assertIn("CVE-2024-0001", result.cve_ids)
        self.assertEqual("", result.kev_score)

    def test_cves_with_kev_hit_is_critical(self):
        from checks.cve_scanner import cve_to_check_result
        cves = [
            {"cve_id": "CVE-2024-0001", "description": "mongodb vulnerability", "cvss_score": 8.0, "published": ""},
        ]
        kev = {
            "CVE-2024-0001": {
                "cveID": "CVE-2024-0001",
                "dateAdded": "2024-01-15",
                "requiredAction": "Apply patch immediately",
            }
        }
        result = cve_to_check_result(cves, kev, "mongodb", "7.0.5", "/usr/bin/mongod")
        self.assertEqual(Status.FAIL, result.status)
        self.assertEqual(Severity.CRITICAL, result.severity)
        self.assertIn("CISA KEV", result.kev_score)

    def test_critical_cvss_score_is_critical(self):
        from checks.cve_scanner import cve_to_check_result
        cves = [
            {"cve_id": "CVE-2024-0001", "description": "mongodb vulnerability", "cvss_score": 9.8, "published": ""},
        ]
        result = cve_to_check_result(cves, {}, "mongodb", "7.0.5", "/usr/bin/mongod")
        self.assertEqual(Severity.CRITICAL, result.severity)

    def test_product_label_is_mongodb(self):
        from checks.cve_scanner import cve_to_check_result
        result = cve_to_check_result([], {}, "mongodb", "7.0.5", "/usr/bin/mongod")
        self.assertIn("MongoDB", result.title)


# ---------------------------------------------------------------------------
# FakeRunner for container tests
# ---------------------------------------------------------------------------

class FakeRunner:
    def __init__(
        self,
        mode="direct",
        container=None,
        pod=None,
        namespace="default",
        docker_inspect=None,
        pod_inspect_data=None,
        cmd_line_opts=None,
        users=None,
        roles=None,
        version=None,
    ):
        self.mode = mode
        self.container = container
        self.pod = pod
        self.namespace = namespace
        self._docker_inspect = docker_inspect
        self._pod_inspect = pod_inspect_data
        self._cmd_line_opts = cmd_line_opts or {}
        self._users = users or []
        self._roles = roles or []
        self._version = version
        self.last_error = None
        self.command_log = []

    def container_inspect(self):
        return self._docker_inspect or {}

    def pod_inspect(self):
        return self._pod_inspect or {}

    def get_cmd_line_opts(self):
        return self._cmd_line_opts

    def get_users(self):
        return self._users

    def get_roles(self):
        return self._roles

    def get_version(self):
        return self._version

    def test_connection(self):
        return True

    def snapshot(self):
        return {
            "cmd_line_opts": self._cmd_line_opts,
            "server_status": {},
            "version": self._version,
            "command_log_tail": [],
            "last_error": None,
            "container_meta": self._docker_inspect or self._pod_inspect,
        }


# ---------------------------------------------------------------------------
# Hardened / insecure docker inspect fixtures
# ---------------------------------------------------------------------------

_HARDENED_DOCKER_INSPECT = {
    "Config": {"User": "999"},
    "HostConfig": {
        "Privileged": False,
        "CapAdd": None,
        "CapDrop": ["ALL"],
        "ReadonlyRootfs": True,
        "Memory": 536870912,    # 512 MiB
        "NanoCpus": 1000000000, # 1 CPU
        "NetworkMode": "bridge",
        "PidMode": "",
        "IpcMode": "private",
    },
}

_INSECURE_DOCKER_INSPECT = {
    "Config": {"User": ""},
    "HostConfig": {
        "Privileged": True,
        "CapAdd": ["SYS_ADMIN", "NET_ADMIN"],
        "CapDrop": [],
        "ReadonlyRootfs": False,
        "Memory": 0,
        "NanoCpus": 0,
        "NetworkMode": "host",
        "PidMode": "host",
        "IpcMode": "host",
    },
}

_HARDENED_POD_INSPECT = {
    "spec": {
        "hostNetwork": False,
        "hostPID": False,
        "hostIPC": False,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 999},
        "containers": [
            {
                "name": "mongo",
                "securityContext": {
                    "privileged": False,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"], "add": []},
                },
                "resources": {
                    "limits": {"memory": "512Mi", "cpu": "1"},
                },
            }
        ],
    }
}

_INSECURE_POD_INSPECT = {
    "spec": {
        "hostNetwork": True,
        "hostPID": True,
        "hostIPC": True,
        "securityContext": {},
        "containers": [
            {
                "name": "mongo",
                "securityContext": {
                    "privileged": True,
                    "allowPrivilegeEscalation": True,
                    "readOnlyRootFilesystem": False,
                    "capabilities": {"drop": [], "add": ["SYS_ADMIN"]},
                },
                "resources": {},
            }
        ],
    }
}


# ---------------------------------------------------------------------------
# Container checker tests — docker
# ---------------------------------------------------------------------------

class ContainerCheckerDockerTests(unittest.TestCase):
    def _results(self, inspect_data):
        runner = FakeRunner(mode="docker", container="mongo-test", docker_inspect=inspect_data)
        return {r.check_id: r for r in MongoContainerChecker(runner).run()}

    def test_hardened_docker_all_pass(self):
        by_id = self._results(_HARDENED_DOCKER_INSPECT)
        failing = [r for r in by_id.values() if r.status.value in {"FAIL", "ERROR", "WARN"}]
        self.assertEqual([], failing, msg=[(r.check_id, r.status, r.actual) for r in failing])

    def test_insecure_docker_surfaces_all_failures(self):
        by_id = self._results(_INSECURE_DOCKER_INSPECT)
        self.assertEqual("FAIL", by_id["MO-CONT-001"].status.value, "non-root check")
        self.assertEqual("FAIL", by_id["MO-CONT-002"].status.value, "privileged check")
        self.assertEqual("FAIL", by_id["MO-CONT-003"].status.value, "dangerous caps check")
        self.assertIn(by_id["MO-CONT-004"].status.value, {"WARN", "FAIL"}, "readonly rootfs")
        self.assertEqual("FAIL", by_id["MO-CONT-005"].status.value, "resource limits check")
        self.assertEqual("FAIL", by_id["MO-CONT-006"].status.value, "host namespaces check")

    def test_direct_mode_all_skip(self):
        runner = FakeRunner(mode="direct")
        results = MongoContainerChecker(runner).run()
        self.assertTrue(all(r.status.value == "SKIP" for r in results))
        self.assertEqual(6, len(results))

    def test_docker_inspect_failure_all_error(self):
        runner = FakeRunner(mode="docker", container="mongo-test", docker_inspect=None)
        results = MongoContainerChecker(runner).run()
        self.assertTrue(all(r.status.value == "ERROR" for r in results))
        self.assertEqual(6, len(results))

    def test_dangerous_cap_add_only_no_drop_is_fail(self):
        inspect = {
            "Config": {"User": "999"},
            "HostConfig": {
                "Privileged": False,
                "CapAdd": ["NET_RAW"],
                "CapDrop": [],
                "ReadonlyRootfs": True,
                "Memory": 512 * 1024 * 1024,
                "NanoCpus": 1_000_000_000,
                "NetworkMode": "bridge",
                "PidMode": "",
                "IpcMode": "private",
            },
        }
        by_id = self._results(inspect)
        self.assertEqual("FAIL", by_id["MO-CONT-003"].status.value)

    def test_partial_resource_limits_is_warn(self):
        inspect = {
            "Config": {"User": "999"},
            "HostConfig": {
                "Privileged": False,
                "CapAdd": None,
                "CapDrop": ["ALL"],
                "ReadonlyRootfs": True,
                "Memory": 512 * 1024 * 1024,
                "NanoCpus": 0,  # CPU limit not set
                "NetworkMode": "bridge",
                "PidMode": "",
                "IpcMode": "private",
            },
        }
        by_id = self._results(inspect)
        self.assertEqual("WARN", by_id["MO-CONT-005"].status.value)

    def test_evidence_captured_for_each_check(self):
        by_id = self._results(_HARDENED_DOCKER_INSPECT)
        for r in by_id.values():
            self.assertTrue(len(r.evidence) >= 1, f"{r.check_id} has no evidence")

    def test_check_ids_are_mongo_prefixed(self):
        by_id = self._results(_HARDENED_DOCKER_INSPECT)
        for check_id in by_id:
            self.assertTrue(check_id.startswith("MO-"), f"Expected MO- prefix: {check_id}")


# ---------------------------------------------------------------------------
# Container checker tests — kubectl
# ---------------------------------------------------------------------------

class ContainerCheckerKubectlTests(unittest.TestCase):
    def _results(self, pod_data):
        runner = FakeRunner(
            mode="kubectl",
            pod="mongo-0",
            namespace="prod",
            pod_inspect_data=pod_data,
        )
        return {r.check_id: r for r in MongoContainerChecker(runner).run()}

    def test_hardened_kubectl_all_pass(self):
        by_id = self._results(_HARDENED_POD_INSPECT)
        failing = [r for r in by_id.values() if r.status.value in {"FAIL", "ERROR", "WARN"}]
        self.assertEqual([], failing, msg=[(r.check_id, r.status, r.actual) for r in failing])

    def test_insecure_kubectl_surfaces_all_failures(self):
        by_id = self._results(_INSECURE_POD_INSPECT)
        self.assertIn(by_id["MO-CONT-001"].status.value, {"FAIL", "WARN"}, "non-root check")
        self.assertEqual("FAIL", by_id["MO-CONT-002"].status.value, "privileged check")
        self.assertEqual("FAIL", by_id["MO-CONT-003"].status.value, "dangerous caps check")
        self.assertIn(by_id["MO-CONT-004"].status.value, {"WARN", "FAIL"}, "readonly rootfs")
        self.assertEqual("FAIL", by_id["MO-CONT-005"].status.value, "resource limits check")
        self.assertEqual("FAIL", by_id["MO-CONT-006"].status.value, "host namespaces check")

    def test_kubectl_inspect_failure_all_error(self):
        runner = FakeRunner(mode="kubectl", pod="mongo-0", namespace="prod", pod_inspect_data=None)
        results = MongoContainerChecker(runner).run()
        self.assertTrue(all(r.status.value == "ERROR" for r in results))
        self.assertEqual(6, len(results))


# ---------------------------------------------------------------------------
# Auth checker tests
# ---------------------------------------------------------------------------

class AuthCheckerTests(unittest.TestCase):
    def test_auth_enabled_pass(self):
        from checks.auth_checks import MongoAuthChecker
        runner = FakeRunner(
            cmd_line_opts={
                "parsed": {"security": {"authorization": "enabled"}},
                "argv": ["mongod", "--config", "/etc/mongod.conf"],
            }
        )
        results = {r.check_id: r for r in MongoAuthChecker(runner).run()}
        self.assertEqual("PASS", results["MO-AUTH-001"].status.value)
        self.assertEqual("PASS", results["MO-AUTH-005"].status.value)

    def test_auth_disabled_fail(self):
        from checks.auth_checks import MongoAuthChecker
        runner = FakeRunner(
            cmd_line_opts={
                "parsed": {"security": {"authorization": "disabled"}},
                "argv": ["mongod"],
            }
        )
        results = {r.check_id: r for r in MongoAuthChecker(runner).run()}
        self.assertEqual("FAIL", results["MO-AUTH-001"].status.value)

    def test_noauth_flag_fails(self):
        from checks.auth_checks import MongoAuthChecker
        runner = FakeRunner(
            cmd_line_opts={
                "parsed": {},
                "argv": ["mongod", "--noauth"],
            }
        )
        results = {r.check_id: r for r in MongoAuthChecker(runner).run()}
        self.assertEqual("FAIL", results["MO-AUTH-001"].status.value)

    def test_connection_failure_returns_errors(self):
        from checks.auth_checks import MongoAuthChecker
        runner = FakeRunner(cmd_line_opts={})
        results = MongoAuthChecker(runner).run()
        # Empty opts means connection failed — should get ERROR statuses
        error_results = [r for r in results if r.status == Status.ERROR]
        self.assertGreater(len(error_results), 0)


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------

class CliIntegrationTests(unittest.TestCase):
    def test_cli_json_shape_contains_summary_and_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            outfile = Path(tmp) / "results.json"
            proc = subprocess.run(
                [
                    "python3",
                    "audit.py",
                    "--mode", "direct",
                    "--host", "127.0.0.1",
                    "--port", "27099",
                    "--json", str(outfile),
                    "--quiet",
                    "--skip-cve",
                ],
                cwd=Path(__file__).resolve().parents[1],
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, proc.returncode, msg=proc.stderr)
            document = json.loads(outfile.read_text())
            self.assertIn("summary", document)
            self.assertIn("snapshot", document)
            self.assertIn("results", document)
            self.assertIn("risk_posture", document["summary"])
            self.assertIn("cmd_line_opts", document["snapshot"])


# ---------------------------------------------------------------------------
# Helpers for output module tests
# ---------------------------------------------------------------------------

def _fake_results():
    """Return two minimal CheckResult objects for output-layer tests."""
    return [
        CheckResult(
            check_id="MO-AUTH-001",
            title="MongoDB authentication must be enabled",
            status=Status.FAIL,
            severity=Severity.CRITICAL,
            benchmark_control_id="2.1",
            nist_800_53_controls=["IA-2"],
            fedramp_control="IA-2",
            description="Authentication must be enabled in MongoDB.",
            actual="security.authorization=disabled",
            expected="security.authorization=enabled",
            remediation="Enable authentication in mongod.conf.",
            references=["https://www.mongodb.com/docs/manual/tutorial/enable-authentication/"],
            category="Authentication",
            evidence_type="runtime-config",
            evidence=[{"source": "getCmdLineOpts", "value": {"authorization": "disabled"}}],
        ),
        CheckResult(
            check_id="MO-CONT-001",
            title="Verify MongoDB process runs as a non-root user",
            status=Status.PASS,
            severity=Severity.HIGH,
            benchmark_control_id="7.1",
            nist_800_53_controls=["AC-6"],
            fedramp_control=None,
            description="MongoDB should run as non-root.",
            actual="User=999",
            expected="non-root UID",
            remediation="Set runAsUser: 999.",
            references=[],
            category="Container",
            evidence_type="container-config",
            evidence=[{"source": "docker.user", "value": "999"}],
        ),
    ]


_FAKE_TARGET = {
    "mode": "direct",
    "display_name": "127.0.0.1:27017",
    "timestamp": "2026-03-19T00:00:00+00:00",
    "connected": False,
    "namespace": None,
    "container": None,
    "pod": None,
    "host": "127.0.0.1",
    "port": 27017,
    "username": None,
    "auth_db": "admin",
    "tls": False,
    "last_error": None,
}

_FAKE_SUMMARY = {
    "status_counts": {"FAIL": 1, "PASS": 1},
    "severity_counts": {"CRITICAL": 1, "HIGH": 1},
    "actionable_findings": 1,
    "risk_posture": "HIGH RISK",
}

_FAKE_SNAPSHOT = {
    "cmd_line_opts": {},
    "server_status": {},
    "version": None,
    "command_log_tail": [],
    "last_error": None,
    "container_meta": None,
}


# ---------------------------------------------------------------------------
# SARIF output tests
# ---------------------------------------------------------------------------

class SarifOutputTests(unittest.TestCase):
    def setUp(self):
        self.results = _fake_results()
        self.doc = build_sarif(self.results, _FAKE_TARGET, "mongo-stig-audit", "0.1.0-draft")

    def test_sarif_top_level_shape(self):
        self.assertEqual("2.1.0", self.doc["version"])
        self.assertIn("$schema", self.doc)
        self.assertIn("runs", self.doc)
        self.assertEqual(1, len(self.doc["runs"]))

    def test_rules_deduplicated_one_per_check_id(self):
        rules = self.doc["runs"][0]["tool"]["driver"]["rules"]
        rule_ids = [r["id"] for r in rules]
        self.assertEqual(len(rule_ids), len(set(rule_ids)), "Duplicate rule IDs")
        self.assertIn("MO-AUTH-001", rule_ids)
        self.assertIn("MO-CONT-001", rule_ids)

    def test_results_count_matches_input(self):
        sarif_results = self.doc["runs"][0]["results"]
        self.assertEqual(len(self.results), len(sarif_results))

    def test_fail_maps_to_error_level(self):
        sarif_results = self.doc["runs"][0]["results"]
        fail_entry = next(r for r in sarif_results if r["ruleId"] == "MO-AUTH-001")
        self.assertEqual("error", fail_entry["level"])

    def test_pass_maps_to_none_level(self):
        sarif_results = self.doc["runs"][0]["results"]
        pass_entry = next(r for r in sarif_results if r["ruleId"] == "MO-CONT-001")
        self.assertEqual("none", pass_entry["level"])

    def test_rule_tags_include_nist_and_benchmark(self):
        rules = {r["id"]: r for r in self.doc["runs"][0]["tool"]["driver"]["rules"]}
        tags = rules["MO-AUTH-001"]["properties"]["tags"]
        self.assertIn("IA-2", tags)
        self.assertIn("FedRAMP:IA-2", tags)
        self.assertIn("benchmark:2.1", tags)

    def test_result_has_location_with_mongodb_uri(self):
        sarif_results = self.doc["runs"][0]["results"]
        loc = sarif_results[0]["locations"][0]["physicalLocation"]["artifactLocation"]
        self.assertTrue(loc["uri"].startswith("mongodb://"))

    def test_result_properties_carry_status_and_severity(self):
        sarif_results = self.doc["runs"][0]["results"]
        fail_entry = next(r for r in sarif_results if r["ruleId"] == "MO-AUTH-001")
        props = fail_entry["properties"]
        self.assertEqual("FAIL", props["status"])
        self.assertEqual("CRITICAL", props["severity"])

    def test_driver_info_uri_is_mongo_stig_audit(self):
        driver = self.doc["runs"][0]["tool"]["driver"]
        self.assertIn("mongo-stig-audit", driver.get("informationUri", ""))

    def test_uri_base_id_is_mongo_target(self):
        uri_base_ids = self.doc["runs"][0]["originalUriBaseIds"]
        self.assertIn("MONGO_TARGET", uri_base_ids)


# ---------------------------------------------------------------------------
# Evidence bundle tests
# ---------------------------------------------------------------------------

class BundleOutputTests(unittest.TestCase):
    def setUp(self):
        self.results = _fake_results()
        document = {
            "schema_version": "2026-03-19",
            "tool": {"name": "mongo-stig-audit", "version": "0.1.0-draft"},
            "target": _FAKE_TARGET,
            "summary": _FAKE_SUMMARY,
            "snapshot": _FAKE_SNAPSHOT,
            "results": [r.to_dict() for r in self.results],
        }
        self.raw = build_bundle(
            document, self.results, _FAKE_TARGET, _FAKE_SUMMARY,
            _FAKE_SNAPSHOT, "mongo-stig-audit", "0.1.0-draft",
        )
        self.zf = zipfile.ZipFile(io.BytesIO(self.raw))

    def tearDown(self):
        self.zf.close()

    def test_bundle_is_valid_zip(self):
        self.assertIsInstance(self.zf, zipfile.ZipFile)

    def test_required_top_level_files_present(self):
        names = self.zf.namelist()
        for required in ("manifest.json", "results.json", "results.sarif", "snapshot.json", "summary.txt"):
            self.assertIn(required, names, f"Missing {required}")

    def test_evidence_file_per_check(self):
        names = self.zf.namelist()
        for r in self.results:
            self.assertIn(f"evidence/{r.check_id}.json", names)

    def test_manifest_lists_all_contents(self):
        manifest = json.loads(self.zf.read("manifest.json"))
        self.assertIn("contents", manifest)
        self.assertIn("manifest.json", manifest["contents"])
        self.assertIn("results.sarif", manifest["contents"])
        for r in self.results:
            self.assertIn(f"evidence/{r.check_id}.json", manifest["contents"])

    def test_manifest_has_tool_and_target(self):
        manifest = json.loads(self.zf.read("manifest.json"))
        self.assertEqual("mongo-stig-audit", manifest["tool"]["name"])
        self.assertIn("target", manifest)

    def test_embedded_sarif_is_valid(self):
        sarif = json.loads(self.zf.read("results.sarif"))
        self.assertEqual("2.1.0", sarif["version"])
        self.assertIn("runs", sarif)

    def test_embedded_results_json_is_valid(self):
        doc = json.loads(self.zf.read("results.json"))
        self.assertIn("results", doc)
        self.assertIn("summary", doc)
        self.assertIn("snapshot", doc)

    def test_evidence_file_has_expected_fields(self):
        ev = json.loads(self.zf.read("evidence/MO-AUTH-001.json"))
        for field in ("check_id", "title", "status", "severity", "actual", "expected", "evidence"):
            self.assertIn(field, ev, f"Missing field {field} in evidence file")

    def test_summary_txt_contains_mongo_stig_audit(self):
        txt = self.zf.read("summary.txt").decode()
        self.assertIn("mongo-stig-audit", txt)
        self.assertIn("127.0.0.1:27017", txt)

    def test_cli_bundle_flag_produces_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "audit-bundle.zip"
            proc = subprocess.run(
                [
                    "python3", "audit.py",
                    "--mode", "direct",
                    "--host", "127.0.0.1", "--port", "27099",
                    "--bundle", str(out),
                    "--quiet",
                    "--skip-cve",
                ],
                cwd=Path(__file__).resolve().parents[1],
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, proc.returncode, msg=proc.stderr)
            self.assertTrue(out.exists())
            with zipfile.ZipFile(str(out)) as zf:
                names = zf.namelist()
            self.assertIn("manifest.json", names)
            self.assertIn("results.sarif", names)
            self.assertIn("snapshot.json", names)


# ---------------------------------------------------------------------------
# MongoRunner connection string tests
# ---------------------------------------------------------------------------

class MongoRunnerConnectionStringTests(unittest.TestCase):
    """Tests for MongoRunner._connection_string() — pure logic, no I/O."""

    def _runner(self, **kwargs):
        from runner import MongoRunner
        defaults = dict(mode="direct", host="127.0.0.1", port=27017, auth_db="admin", tls=False)
        defaults.update(kwargs)
        return MongoRunner(**defaults)

    def test_no_tls_uses_mongodb_scheme(self):
        r = self._runner(tls=False)
        cs = r._connection_string()
        self.assertTrue(cs.startswith("mongodb://"), f"Expected mongodb:// scheme, got: {cs}")
        self.assertNotIn("mongodb+srv", cs)
        self.assertNotIn("?tls=true", cs)

    def test_tls_uses_query_param_not_srv(self):
        r = self._runner(tls=True)
        cs = r._connection_string()
        self.assertTrue(cs.startswith("mongodb://"), f"Expected mongodb:// scheme, got: {cs}")
        self.assertNotIn("mongodb+srv", cs, "TLS must not use mongodb+srv scheme")
        self.assertIn("?tls=true", cs, "TLS must append ?tls=true query param")

    def test_credentials_embedded(self):
        r = self._runner(username="admin", password="s3cr3t")
        cs = r._connection_string()
        self.assertIn("admin:s3cr3t@", cs)

    def test_no_credentials_omits_at_sign(self):
        r = self._runner(username=None, password=None)
        cs = r._connection_string()
        self.assertNotIn("@", cs)

    def test_host_and_port_present(self):
        r = self._runner(host="10.0.0.5", port=27099)
        cs = r._connection_string()
        self.assertIn("10.0.0.5:27099", cs)

    def test_auth_db_in_path(self):
        r = self._runner(auth_db="mydb")
        cs = r._connection_string()
        self.assertIn("/mydb", cs)

    def test_tls_and_credentials(self):
        r = self._runner(tls=True, username="u", password="p", host="db.internal", port=27017)
        cs = r._connection_string()
        self.assertIn("u:p@", cs)
        self.assertIn("db.internal:27017", cs)
        self.assertIn("?tls=true", cs)
        self.assertFalse(cs.startswith("mongodb+srv"), "Must not use +srv with explicit host:port")

    def test_special_chars_in_password_are_url_encoded(self):
        r = self._runner(username="admin", password="P@ss#W0rd!")
        cs = r._connection_string()
        self.assertNotIn("P@ss#W0rd!", cs, "Raw special-char password must be URL-encoded in URI")
        self.assertIn("P%40ss%23W0rd%21", cs, "@ # ! must be percent-encoded")


if __name__ == "__main__":
    unittest.main()
