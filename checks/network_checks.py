"""Network security checks for MongoDB (MO-NET-001 through MO-NET-005).

References:
  CIS MongoDB Container Benchmark v1.0
  NIST SP 800-53 Rev 5: SC-7, SC-5
  NIST SP 800-171 Rev 2: 3.13.1, 3.13.5
"""
from .base import BaseChecker, CheckResult, Severity, Status


class MongoNetworkChecker(BaseChecker):
    """Network exposure and configuration checks via getCmdLineOpts."""

    def run(self) -> list[CheckResult]:
        opts = self.runner.get_cmd_line_opts()
        results = []
        results.append(self._check_bind_ip(opts))
        results.append(self._check_default_port(opts))
        results.append(self._check_http_interface(opts))
        results.append(self._check_rest_api(opts))
        results.append(self._check_compression(opts))
        return results

    def _check_bind_ip(self, opts: dict) -> CheckResult:
        """MO-NET-001: bindIP must not be 0.0.0.0."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-NET-001",
                title="MongoDB must not bind to all network interfaces (0.0.0.0)",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="4.1",
                cis_id="draft-4.1",
                fedramp_control="SC-7",
                nist_800_53_controls=["SC-7"],
                description="Could not evaluate bind address — getCmdLineOpts unavailable.",
                rationale="Binding to 0.0.0.0 exposes MongoDB on all interfaces.",
                actual="getCmdLineOpts unavailable",
                expected="net.bindIp limited to specific interfaces",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#net.bindIp"],
                category="Network",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})

        bind_ip = net.get("bindIp", "")
        bind_ip_all = net.get("bindIpAll", False)

        # Multiple IPs are comma-separated
        bind_addrs = [addr.strip() for addr in (bind_ip or "").split(",") if addr.strip()]

        exposed_addrs = []
        for addr in bind_addrs:
            if addr in ("0.0.0.0", "::", "*", "0.0.0.0/0"):
                exposed_addrs.append(addr)

        if bind_ip_all or exposed_addrs:
            status = Status.FAIL
            if bind_ip_all:
                actual = "net.bindIpAll=true (listens on all interfaces)"
            else:
                actual = f"net.bindIp includes wildcard address(es): {exposed_addrs}"
        elif not bind_addrs:
            # No explicit bind — default in older MongoDB is 0.0.0.0 in older versions
            status = Status.WARN
            actual = "net.bindIp not explicitly configured (default may be 0.0.0.0 in older versions)"
        else:
            status = Status.PASS
            actual = f"net.bindIp={bind_ip!r} (restricted to specific interfaces)"

        return CheckResult(
            check_id="MO-NET-001",
            title="MongoDB must not bind to all network interfaces (0.0.0.0)",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="4.1",
            cis_id="draft-4.1",
            fedramp_control="SC-7",
            nist_800_53_controls=["SC-7", "SC-7(5)"],
            description=(
                "MongoDB must only listen on specific network interfaces. "
                "Binding to 0.0.0.0 or setting bindIpAll: true exposes MongoDB "
                "on all network interfaces including untrusted ones."
            ),
            rationale=(
                "A broad bind address exposes the MongoDB port to every network interface, "
                "including external interfaces. This significantly increases the attack surface. "
                "NIST SP 800-53 SC-7 requires boundary protection limiting exposure to only "
                "necessary interfaces."
            ),
            actual=actual,
            expected="net.bindIp restricted to 127.0.0.1 or specific trusted IPs",
            remediation=(
                "Configure mongod.conf: net:\\n  bindIp: 127.0.0.1,<internal_ip> "
                "Remove net.bindIpAll: true from configuration. "
                "Use firewall rules in addition to bind address restrictions."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#net.bindIp",
                "CIS MongoDB Container Benchmark v1.0 §4.1",
                "NIST SP 800-53 Rev 5 SC-7",
            ],
            category="Network",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.net.bindIp",
                    {"bindIp": bind_ip, "bindIpAll": bind_ip_all, "parsed_addrs": bind_addrs},
                    cmd,
                )
            ],
        )

    def _check_default_port(self, opts: dict) -> CheckResult:
        """MO-NET-002: Default port 27017 warning."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-NET-002",
                title="MongoDB should not use the default port 27017",
                status=Status.ERROR,
                severity=Severity.LOW,
                benchmark_control_id="4.2",
                cis_id="draft-4.2",
                fedramp_control=None,
                nist_800_53_controls=["CM-7"],
                description="Could not evaluate port configuration — getCmdLineOpts unavailable.",
                rationale="Using a non-default port reduces exposure to automated scanning.",
                actual="getCmdLineOpts unavailable",
                expected="net.port != 27017",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#net.port"],
                category="Network",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        port = net.get("port", 27017)

        # Convert to int if string
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            port_int = 27017

        if port_int == 27017:
            status = Status.WARN
            actual = f"net.port={port_int} (default port in use)"
        else:
            status = Status.PASS
            actual = f"net.port={port_int} (non-default port)"

        return CheckResult(
            check_id="MO-NET-002",
            title="MongoDB should not use the default port 27017",
            status=status,
            severity=Severity.LOW,
            benchmark_control_id="4.2",
            cis_id="draft-4.2",
            fedramp_control=None,
            nist_800_53_controls=["CM-7"],
            description=(
                "MongoDB listens on port 27017 by default. Using a non-default port "
                "provides minor security through obscurity and reduces automated scan exposure."
            ),
            rationale=(
                "Port 27017 is well-known and is targeted by automated scanners and MongoDB-specific "
                "attack tools. Changing the default port adds a layer of defense. "
                "This is a low-severity finding since port changes alone are not a security control."
            ),
            actual=actual,
            expected="net.port set to a non-default value",
            remediation=(
                "Consider changing the port in mongod.conf: net:\\n  port: <non-default-port> "
                "Ensure firewall rules are updated. Note: port security through obscurity "
                "is supplementary — proper authentication and network controls are primary."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#net.port",
                "CIS MongoDB Container Benchmark v1.0 §4.2",
            ],
            category="Network",
            evidence_type="runtime-config",
            evidence=[
                self.evidence("getCmdLineOpts.parsed.net.port", port_int, cmd)
            ],
        )

    def _check_http_interface(self, opts: dict) -> CheckResult:
        """MO-NET-003: HTTP status interface disabled (net.http.enabled = false)."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-NET-003",
                title="MongoDB HTTP status interface must be disabled",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="4.3",
                cis_id="draft-4.3",
                fedramp_control="CM-7",
                nist_800_53_controls=["CM-7", "SC-7"],
                description="Could not evaluate HTTP interface status — getCmdLineOpts unavailable.",
                rationale="The HTTP interface exposes server status without authentication.",
                actual="getCmdLineOpts unavailable",
                expected="net.http.enabled=false",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/v3.6/reference/configuration-options/#net.http.enabled"],
                category="Network",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        http = net.get("http", {})

        http_enabled = http.get("enabled", False)

        # In MongoDB 3.6+, HTTP interface was removed
        # In older versions it was enabled by default; check for explicit enablement
        if http_enabled is True:
            status = Status.FAIL
            actual = "net.http.enabled=true (HTTP interface enabled)"
        else:
            status = Status.PASS
            actual = f"net.http.enabled={http_enabled!r} (HTTP interface disabled or not configured)"

        return CheckResult(
            check_id="MO-NET-003",
            title="MongoDB HTTP status interface must be disabled",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="4.3",
            cis_id="draft-4.3",
            fedramp_control="CM-7",
            nist_800_53_controls=["CM-7", "SC-7"],
            description=(
                "The MongoDB HTTP status interface (deprecated in 3.2, removed in 3.6) "
                "must not be enabled as it exposes operational data without authentication."
            ),
            rationale=(
                "The HTTP interface exposed MongoDB server status and operational data "
                "on port 28017 without requiring authentication. It was removed in MongoDB 3.6 "
                "but may still be configurable in older deployments. "
                "NIST SP 800-53 CM-7 requires disabling unnecessary functionality."
            ),
            actual=actual,
            expected="net.http.enabled=false or not configured",
            remediation=(
                "If running MongoDB < 3.6, disable the HTTP interface: "
                "net:\\n  http:\\n    enabled: false "
                "Upgrade to MongoDB 6.0+ where this interface has been removed."
            ),
            references=[
                "https://www.mongodb.com/docs/v3.6/reference/configuration-options/#net.http.enabled",
                "CIS MongoDB Container Benchmark v1.0 §4.3",
                "NIST SP 800-53 Rev 5 CM-7",
            ],
            category="Network",
            evidence_type="runtime-config",
            evidence=[
                self.evidence("getCmdLineOpts.parsed.net.http", http, cmd)
            ],
        )

    def _check_rest_api(self, opts: dict) -> CheckResult:
        """MO-NET-004: REST API disabled (net.http.RESTInterfaceEnabled = false)."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-NET-004",
                title="MongoDB REST API interface must be disabled",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="4.4",
                cis_id="draft-4.4",
                fedramp_control="CM-7",
                nist_800_53_controls=["CM-7", "AC-17"],
                description="Could not evaluate REST API status — getCmdLineOpts unavailable.",
                rationale="The REST API provides unauthenticated read access to MongoDB data.",
                actual="getCmdLineOpts unavailable",
                expected="net.http.RESTInterfaceEnabled=false",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/v3.6/reference/configuration-options/"],
                category="Network",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        http = net.get("http", {})

        rest_enabled = http.get("RESTInterfaceEnabled", False)

        if rest_enabled is True:
            status = Status.FAIL
            actual = "net.http.RESTInterfaceEnabled=true (REST API enabled)"
        else:
            status = Status.PASS
            actual = f"net.http.RESTInterfaceEnabled={rest_enabled!r} (REST API disabled)"

        return CheckResult(
            check_id="MO-NET-004",
            title="MongoDB REST API interface must be disabled",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="4.4",
            cis_id="draft-4.4",
            fedramp_control="CM-7",
            nist_800_53_controls=["CM-7", "AC-17"],
            description=(
                "The MongoDB REST interface (net.http.RESTInterfaceEnabled) must not be enabled "
                "as it provides unauthenticated read access to the database."
            ),
            rationale=(
                "The REST interface allowed HTTP GET requests to query MongoDB data without "
                "authentication. It was deprecated in MongoDB 3.2 and removed in 3.6. "
                "Any enabled REST interface in older deployments is a critical risk. "
                "NIST SP 800-53 CM-7 requires disabling all unnecessary services."
            ),
            actual=actual,
            expected="net.http.RESTInterfaceEnabled=false or not configured",
            remediation=(
                "If using MongoDB < 3.6, disable the REST interface: "
                "net:\\n  http:\\n    RESTInterfaceEnabled: false "
                "Upgrade to MongoDB 6.0+ where this interface no longer exists."
            ),
            references=[
                "https://www.mongodb.com/docs/v3.6/reference/configuration-options/#net.http.RESTInterfaceEnabled",
                "CIS MongoDB Container Benchmark v1.0 §4.4",
                "NIST SP 800-53 Rev 5 CM-7",
            ],
            category="Network",
            evidence_type="runtime-config",
            evidence=[
                self.evidence("getCmdLineOpts.parsed.net.http.RESTInterfaceEnabled", rest_enabled, cmd)
            ],
        )

    def _check_compression(self, opts: dict) -> CheckResult:
        """MO-NET-005: Wire protocol compression check."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-NET-005",
                title="Wire protocol compression configuration should be reviewed",
                status=Status.ERROR,
                severity=Severity.LOW,
                benchmark_control_id="4.5",
                cis_id="draft-4.5",
                fedramp_control=None,
                nist_800_53_controls=["SC-8"],
                description="Could not evaluate wire compression — getCmdLineOpts unavailable.",
                rationale="Compression with TLS can be vulnerable to CRIME/BREACH-style attacks.",
                actual="getCmdLineOpts unavailable",
                expected="net.compression.compressors reviewed",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#net.compression.compressors"],
                category="Network",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        compression = net.get("compression", {})
        compressors = compression.get("compressors", "")

        # If TLS is enabled and compression is enabled, this can be a concern
        tls_cfg = net.get("tls", {})
        ssl_cfg = net.get("ssl", {})
        tls_mode = tls_cfg.get("mode", "") or ssl_cfg.get("mode", "")
        tls_enabled = tls_mode not in ("", "disabled")

        if compressors and tls_enabled:
            status = Status.WARN
            actual = f"compressors={compressors!r} with TLS enabled (potential CRIME-like attack vector)"
        elif not compressors:
            status = Status.PASS
            actual = "net.compression.compressors not configured (compression disabled)"
        else:
            status = Status.PASS
            actual = f"compressors={compressors!r} (TLS not enabled, compression only)"

        return CheckResult(
            check_id="MO-NET-005",
            title="Wire protocol compression configuration should be reviewed",
            status=status,
            severity=Severity.LOW,
            benchmark_control_id="4.5",
            cis_id="draft-4.5",
            fedramp_control=None,
            nist_800_53_controls=["SC-8"],
            description=(
                "MongoDB wire protocol compression (snappy, zlib, zstd) can be used to reduce "
                "bandwidth but may introduce CRIME/BREACH-style vulnerabilities when combined "
                "with TLS encryption."
            ),
            rationale=(
                "Combining compression with TLS can leak information about encrypted content "
                "via compression ratio oracles (CRIME attack). For high-sensitivity data, "
                "consider disabling compression when TLS is in use, or use zstd which is "
                "considered more resistant to such attacks."
            ),
            actual=actual,
            expected="Compression disabled or using zstd; reviewed in context of TLS usage",
            remediation=(
                "To disable compression: net:\\n  compression:\\n    compressors: disabled "
                "If compression is required for performance, prefer zstd over snappy/zlib. "
                "Review in context of data sensitivity and network trust."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#net.compression.compressors",
                "CIS MongoDB Container Benchmark v1.0 §4.5",
            ],
            category="Network",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.net.compression",
                    {"compressors": compressors, "tls_mode": tls_mode},
                    cmd,
                )
            ],
        )
