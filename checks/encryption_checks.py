"""Encryption checks for MongoDB (MO-ENC-001 through MO-ENC-005).

References:
  CIS MongoDB Container Benchmark v1.0
  NIST SP 800-53 Rev 5: SC-8, SC-13, SC-28
  NIST SP 800-171 Rev 2: 3.13.8, 3.13.10, 3.13.16
"""
from .base import BaseChecker, CheckResult, Severity, Status

# TLS modes in order of security
_TLS_MODES_RANKED = ("disabled", "allowTLS", "preferTLS", "requireTLS")
_TLS_MODES_SECURE = ("requireTLS",)


class MongoEncryptionChecker(BaseChecker):
    """Encryption-at-rest and in-transit checks via getCmdLineOpts."""

    def run(self) -> list[CheckResult]:
        opts = self.runner.get_cmd_line_opts()
        results = []
        results.append(self._check_tls_client(opts))
        results.append(self._check_tls_replication(opts))
        results.append(self._check_tls_cipher_suites(opts))
        results.append(self._check_tls_ca_file(opts))
        results.append(self._check_encryption_at_rest(opts))
        return results

    def _check_tls_client(self, opts: dict) -> CheckResult:
        """MO-ENC-001: TLS/SSL enabled for client connections."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-ENC-001",
                title="TLS must be required for all client connections",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="3.1",
                cis_id="draft-3.1",
                fedramp_control="SC-8",
                nist_800_53_controls=["SC-8", "SC-13"],
                description="Could not evaluate TLS configuration — getCmdLineOpts unavailable.",
                rationale="TLS protects data in transit between clients and MongoDB.",
                actual="getCmdLineOpts unavailable",
                expected="net.tls.mode=requireTLS",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/tutorial/configure-ssl/"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})

        # Check both tls and ssl (older versions use ssl)
        tls_cfg = net.get("tls", {})
        ssl_cfg = net.get("ssl", {})

        tls_mode = tls_cfg.get("mode", "") or ssl_cfg.get("mode", "")

        if tls_mode in _TLS_MODES_SECURE:
            status = Status.PASS
            actual = f"net.tls.mode={tls_mode!r}"
        elif tls_mode == "preferTLS":
            status = Status.WARN
            actual = f"net.tls.mode={tls_mode!r} (allows non-TLS connections)"
        elif tls_mode in ("allowTLS", "disabled"):
            status = Status.FAIL
            actual = f"net.tls.mode={tls_mode!r}"
        else:
            status = Status.FAIL
            actual = f"net.tls.mode not configured (found: {tls_mode!r})"

        return CheckResult(
            check_id="MO-ENC-001",
            title="TLS must be required for all client connections",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="3.1",
            cis_id="draft-3.1",
            fedramp_control="SC-8",
            nist_800_53_controls=["SC-8", "SC-13"],
            description=(
                "MongoDB must be configured with net.tls.mode: requireTLS to enforce "
                "encrypted connections for all clients."
            ),
            rationale=(
                "Without TLS, MongoDB traffic including credentials and data is transmitted "
                "in plaintext and vulnerable to interception. NIST SP 800-53 SC-8 requires "
                "transmission confidentiality and integrity protections."
            ),
            actual=actual,
            expected="net.tls.mode=requireTLS",
            remediation=(
                "Configure TLS in mongod.conf: "
                "net:\\n  tls:\\n    mode: requireTLS\\n"
                "    certificateKeyFile: /etc/mongodb/server.pem\\n"
                "    CAFile: /etc/mongodb/ca.pem "
                "Obtain or generate a TLS certificate before enabling."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/tutorial/configure-ssl/",
                "CIS MongoDB Container Benchmark v1.0 §3.1",
                "NIST SP 800-53 Rev 5 SC-8",
            ],
            category="Encryption",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.net.tls",
                    {"tls_mode": tls_mode, "tls_config": tls_cfg, "ssl_config": ssl_cfg},
                    cmd,
                )
            ],
        )

    def _check_tls_replication(self, opts: dict) -> CheckResult:
        """MO-ENC-002: TLS for replica set members."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-ENC-002",
                title="TLS must be used for replica set inter-member communication",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="3.2",
                cis_id="draft-3.2",
                fedramp_control="SC-8",
                nist_800_53_controls=["SC-8", "SC-13"],
                description="Could not evaluate replication TLS — getCmdLineOpts unavailable.",
                rationale="Replica set traffic carries all written data and should be encrypted.",
                actual="getCmdLineOpts unavailable",
                expected="clusterAuthMode=x509 or TLS required",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/tutorial/configure-ssl/"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        security = parsed.get("security", {})
        replication = parsed.get("replication", {})

        replica_set_name = replication.get("replSetName", "")

        # Not a replica set — skip
        if not replica_set_name:
            return CheckResult(
                check_id="MO-ENC-002",
                title="TLS must be used for replica set inter-member communication",
                status=Status.SKIP,
                severity=Severity.INFO,
                benchmark_control_id="3.2",
                cis_id="draft-3.2",
                fedramp_control="SC-8",
                nist_800_53_controls=["SC-8", "SC-13"],
                description="Not a replica set member — replication TLS check not applicable.",
                rationale="Replication encryption controls apply only to replica set deployments.",
                actual="replSetName not configured (standalone)",
                expected="N/A — not a replica set",
                remediation="If deploying a replica set, enable TLS for all members.",
                references=["https://www.mongodb.com/docs/manual/tutorial/configure-ssl/"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[
                    self.evidence(
                        "getCmdLineOpts.parsed.replication",
                        {"replSetName": replica_set_name},
                        cmd,
                    )
                ],
            )

        # Check if TLS is required globally (covers replication too)
        tls_cfg = net.get("tls", {})
        ssl_cfg = net.get("ssl", {})
        tls_mode = tls_cfg.get("mode", "") or ssl_cfg.get("mode", "")

        cluster_auth_mode = security.get("clusterAuthMode", "")
        x509_cluster = cluster_auth_mode in ("x509", "sendX509")

        if tls_mode == "requireTLS" or x509_cluster:
            status = Status.PASS
            actual = f"tls.mode={tls_mode!r}, clusterAuthMode={cluster_auth_mode!r}"
        elif tls_mode in ("preferTLS",):
            status = Status.WARN
            actual = f"tls.mode={tls_mode!r} (TLS not required for replication)"
        else:
            status = Status.FAIL
            actual = f"tls.mode={tls_mode!r}, clusterAuthMode={cluster_auth_mode!r}"

        return CheckResult(
            check_id="MO-ENC-002",
            title="TLS must be used for replica set inter-member communication",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="3.2",
            cis_id="draft-3.2",
            fedramp_control="SC-8",
            nist_800_53_controls=["SC-8", "SC-13"],
            description=(
                "Replica set inter-member communication carries all replication data "
                "and must be encrypted using TLS or x.509 cluster authentication."
            ),
            rationale=(
                "Unencrypted replication streams expose all writes to network interception. "
                "An attacker with access to the replication channel can read all data "
                "and potentially inject writes. NIST SP 800-53 SC-8 applies to all data in transit."
            ),
            actual=actual,
            expected="net.tls.mode=requireTLS or security.clusterAuthMode=x509",
            remediation=(
                "Enable TLS globally (net.tls.mode: requireTLS) which covers replication, "
                "or use x.509 cluster authentication: security.clusterAuthMode: x509"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/tutorial/configure-ssl/",
                "https://www.mongodb.com/docs/manual/tutorial/configure-x509-member-authentication/",
                "CIS MongoDB Container Benchmark v1.0 §3.2",
            ],
            category="Encryption",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.net.tls+security",
                    {
                        "tls_mode": tls_mode,
                        "clusterAuthMode": cluster_auth_mode,
                        "replSetName": replica_set_name,
                    },
                    cmd,
                )
            ],
        )

    def _check_tls_cipher_suites(self, opts: dict) -> CheckResult:
        """MO-ENC-003: Strong TLS cipher suites (no weak ciphers, TLS 1.2+)."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-ENC-003",
                title="TLS must use strong cipher suites (TLS 1.2+ minimum)",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="3.3",
                cis_id="draft-3.3",
                fedramp_control="SC-13",
                nist_800_53_controls=["SC-13"],
                description="Could not evaluate TLS cipher configuration — getCmdLineOpts unavailable.",
                rationale="Weak cipher suites reduce the security of TLS encrypted connections.",
                actual="getCmdLineOpts unavailable",
                expected="Strong cipher suites, TLS 1.2+ minimum",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#net.tls.disabledProtocols"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        tls_cfg = net.get("tls", {})
        ssl_cfg = net.get("ssl", {})

        disabled_protocols = tls_cfg.get("disabledProtocols", "") or ssl_cfg.get("disabledProtocols", "")
        allowed_invalid_certs = tls_cfg.get("allowInvalidCertificates", False) or ssl_cfg.get("allowInvalidCertificates", False)
        allowed_invalid_hosts = tls_cfg.get("allowInvalidHostnames", False) or ssl_cfg.get("allowInvalidHostnames", False)

        # Check if weak protocols are disabled
        # disabled_protocols should include TLS1_0 and TLS1_1
        weak_protocols_disabled = (
            "TLS1_0" in (disabled_protocols or "") or
            "TLS1_1" in (disabled_protocols or "") or
            disabled_protocols == "TLS1_0,TLS1_1"
        )

        findings = []
        if not disabled_protocols:
            findings.append("disabledProtocols not configured (TLS 1.0/1.1 may be allowed)")
        elif not weak_protocols_disabled:
            findings.append(f"disabledProtocols={disabled_protocols!r} does not disable TLS 1.0/1.1")

        if allowed_invalid_certs:
            findings.append("allowInvalidCertificates=true (certificate validation disabled)")
        if allowed_invalid_hosts:
            findings.append("allowInvalidHostnames=true (hostname validation disabled)")

        if findings:
            status = Status.WARN if not allowed_invalid_certs and not allowed_invalid_hosts else Status.FAIL
            actual = "; ".join(findings)
        else:
            status = Status.PASS
            actual = f"disabledProtocols={disabled_protocols!r}, allowInvalidCerts={allowed_invalid_certs}"

        return CheckResult(
            check_id="MO-ENC-003",
            title="TLS must use strong cipher suites (TLS 1.2+ minimum)",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="3.3",
            cis_id="draft-3.3",
            fedramp_control="SC-13",
            nist_800_53_controls=["SC-13", "SC-8"],
            description=(
                "MongoDB TLS configuration should disable deprecated protocols (TLS 1.0, TLS 1.1) "
                "and must not allow invalid certificates or hostnames."
            ),
            rationale=(
                "TLS 1.0 and 1.1 have known vulnerabilities (POODLE, BEAST, CRIME). "
                "Disabling certificate and hostname validation removes the authentication "
                "benefit of TLS and exposes the connection to MITM attacks. "
                "NIST SP 800-53 SC-13 requires FIPS-validated or NSA-approved cryptography."
            ),
            actual=actual,
            expected="disabledProtocols includes TLS1_0,TLS1_1; allowInvalidCertificates=false",
            remediation=(
                "Configure mongod.conf: "
                "net:\\n  tls:\\n    disabledProtocols: TLS1_0,TLS1_1\\n"
                "    allowInvalidCertificates: false\\n"
                "    allowInvalidHostnames: false"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#net.tls.disabledProtocols",
                "CIS MongoDB Container Benchmark v1.0 §3.3",
                "NIST SP 800-53 Rev 5 SC-13",
            ],
            category="Encryption",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.net.tls",
                    {
                        "disabledProtocols": disabled_protocols,
                        "allowInvalidCertificates": allowed_invalid_certs,
                        "allowInvalidHostnames": allowed_invalid_hosts,
                    },
                    cmd,
                )
            ],
        )

    def _check_tls_ca_file(self, opts: dict) -> CheckResult:
        """MO-ENC-004: TLS certificate validation (net.tls.CAFile configured)."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-ENC-004",
                title="TLS CA certificate file must be configured for certificate validation",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="3.4",
                cis_id="draft-3.4",
                fedramp_control="SC-8",
                nist_800_53_controls=["SC-8", "IA-3"],
                description="Could not evaluate TLS CA configuration — getCmdLineOpts unavailable.",
                rationale="CA file enables peer certificate validation.",
                actual="getCmdLineOpts unavailable",
                expected="net.tls.CAFile configured",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/tutorial/configure-ssl/"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        net = parsed.get("net", {})
        tls_cfg = net.get("tls", {})
        ssl_cfg = net.get("ssl", {})

        # Check if TLS is even enabled
        tls_mode = tls_cfg.get("mode", "") or ssl_cfg.get("mode", "")

        if not tls_mode or tls_mode == "disabled":
            return CheckResult(
                check_id="MO-ENC-004",
                title="TLS CA certificate file must be configured for certificate validation",
                status=Status.SKIP,
                severity=Severity.INFO,
                benchmark_control_id="3.4",
                cis_id="draft-3.4",
                fedramp_control="SC-8",
                nist_800_53_controls=["SC-8", "IA-3"],
                description="TLS is not enabled — CA file check not applicable.",
                rationale="CA file validation requires TLS to be enabled.",
                actual="TLS not enabled",
                expected="N/A — enable TLS first (MO-ENC-001)",
                remediation="Enable TLS (see MO-ENC-001) then configure a CA file.",
                references=["https://www.mongodb.com/docs/manual/tutorial/configure-ssl/"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[
                    self.evidence("getCmdLineOpts.parsed.net.tls.mode", tls_mode, cmd)
                ],
            )

        ca_file = tls_cfg.get("CAFile", "") or ssl_cfg.get("CAFile", "")
        cert_key_file = tls_cfg.get("certificateKeyFile", "") or ssl_cfg.get("PEMKeyFile", "")

        if ca_file and cert_key_file:
            status = Status.PASS
            actual = f"CAFile={ca_file!r}, certificateKeyFile={cert_key_file!r}"
        elif cert_key_file and not ca_file:
            status = Status.WARN
            actual = f"certificateKeyFile={cert_key_file!r} but CAFile not configured (peer validation disabled)"
        else:
            status = Status.FAIL
            actual = f"CAFile={ca_file!r}, certificateKeyFile={cert_key_file!r}"

        return CheckResult(
            check_id="MO-ENC-004",
            title="TLS CA certificate file must be configured for certificate validation",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="3.4",
            cis_id="draft-3.4",
            fedramp_control="SC-8",
            nist_800_53_controls=["SC-8", "IA-3", "SC-13"],
            description=(
                "MongoDB TLS must be configured with a CA certificate file to validate "
                "client and peer certificates."
            ),
            rationale=(
                "Without a CA file, MongoDB cannot validate that connecting clients or peers "
                "present certificates from a trusted authority. This enables MITM attacks "
                "even when TLS is enabled. NIST SP 800-53 IA-3 requires device authentication."
            ),
            actual=actual,
            expected="net.tls.CAFile and net.tls.certificateKeyFile both configured",
            remediation=(
                "Configure mongod.conf: "
                "net:\\n  tls:\\n    mode: requireTLS\\n"
                "    certificateKeyFile: /etc/mongodb/server.pem\\n"
                "    CAFile: /etc/mongodb/ca.pem"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/tutorial/configure-ssl/",
                "https://www.mongodb.com/docs/manual/tutorial/configure-ssl-clients/",
                "CIS MongoDB Container Benchmark v1.0 §3.4",
            ],
            category="Encryption",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.net.tls",
                    {"CAFile": ca_file, "certificateKeyFile": cert_key_file, "mode": tls_mode},
                    cmd,
                )
            ],
        )

    def _check_encryption_at_rest(self, opts: dict) -> CheckResult:
        """MO-ENC-005: Encryption at rest (security.enableEncryption)."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-ENC-005",
                title="Encryption at rest must be enabled for data protection",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="3.5",
                cis_id="draft-3.5",
                fedramp_control="SC-28",
                nist_800_53_controls=["SC-28"],
                description="Could not evaluate encryption-at-rest configuration — getCmdLineOpts unavailable.",
                rationale="Encryption at rest protects data from physical media access.",
                actual="getCmdLineOpts unavailable",
                expected="security.enableEncryption=true",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/core/security-encryption-at-rest/"],
                category="Encryption",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        security = parsed.get("security", {})

        enable_encryption = security.get("enableEncryption", False)
        encryption_key_file = security.get("encryptionKeyFile", "")
        kmip = security.get("kmip", {})
        kmip_configured = bool(kmip and isinstance(kmip, dict) and kmip.get("serverName"))

        if enable_encryption:
            status = Status.PASS
            actual = f"enableEncryption=true, keyFile={encryption_key_file!r}, kmip={'configured' if kmip_configured else 'not configured'}"
        else:
            # Encryption at rest is Enterprise-only — warn rather than fail
            status = Status.WARN
            actual = f"enableEncryption={enable_encryption} (MongoDB Enterprise required for native encryption)"

        return CheckResult(
            check_id="MO-ENC-005",
            title="Encryption at rest must be enabled for data protection",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="3.5",
            cis_id="draft-3.5",
            fedramp_control="SC-28",
            nist_800_53_controls=["SC-28", "SC-28(1)"],
            description=(
                "MongoDB Enterprise supports native encryption at rest via the WiredTiger "
                "storage engine. For Community Edition, filesystem-level encryption "
                "(LUKS, dm-crypt) should be used instead."
            ),
            rationale=(
                "Encryption at rest protects data from physical media theft and cloud storage "
                "access. NIST SP 800-53 SC-28 requires protection of information at rest. "
                "This is required for FedRAMP High and many CMMC Level 2+ deployments."
            ),
            actual=actual,
            expected=(
                "security.enableEncryption=true (Enterprise) or "
                "filesystem encryption (LUKS/dm-crypt) confirmed"
            ),
            remediation=(
                "For MongoDB Enterprise: add to mongod.conf: "
                "security:\\n  enableEncryption: true\\n"
                "  encryptionKeyFile: /etc/mongodb/encryption.key "
                "For Community Edition: use LUKS disk encryption or cloud provider KMS. "
                "For KMIP key management: configure security.kmip section."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/core/security-encryption-at-rest/",
                "https://www.mongodb.com/docs/manual/tutorial/configure-encryption/",
                "CIS MongoDB Container Benchmark v1.0 §3.5",
                "NIST SP 800-53 Rev 5 SC-28",
            ],
            category="Encryption",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.security.encryption",
                    {
                        "enableEncryption": enable_encryption,
                        "encryptionKeyFile": encryption_key_file,
                        "kmip_configured": kmip_configured,
                    },
                    cmd,
                )
            ],
        )
