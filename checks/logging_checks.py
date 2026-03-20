"""Logging and auditing checks for MongoDB (MO-LOG-001 through MO-LOG-004).

References:
  CIS MongoDB Container Benchmark v1.0
  NIST SP 800-53 Rev 5: AU-2, AU-3, AU-12
  NIST SP 800-171 Rev 2: 3.3.1, 3.3.2
"""
from .base import BaseChecker, CheckResult, Severity, Status


class MongoLoggingChecker(BaseChecker):
    """Logging and audit configuration checks via getCmdLineOpts."""

    def run(self) -> list[CheckResult]:
        opts = self.runner.get_cmd_line_opts()
        results = []
        results.append(self._check_audit_logging(opts))
        results.append(self._check_syslog_destination(opts))
        results.append(self._check_verbose_logging(opts))
        results.append(self._check_log_rotation(opts))
        return results

    def _check_audit_logging(self, opts: dict) -> CheckResult:
        """MO-LOG-001: Audit logging enabled (Enterprise only)."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-LOG-001",
                title="MongoDB audit logging must be enabled (Enterprise feature)",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="6.1",
                cis_id="draft-6.1",
                fedramp_control="AU-2",
                nist_800_53_controls=["AU-2", "AU-12"],
                description="Could not evaluate audit logging — getCmdLineOpts unavailable.",
                rationale="Audit logging records administrative and security-relevant events.",
                actual="getCmdLineOpts unavailable",
                expected="security.auditLog.destination configured",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/core/auditing/"],
                category="Logging",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        security = parsed.get("security", {})
        audit_log = security.get("auditLog", {})

        audit_destination = audit_log.get("destination", "")
        audit_format = audit_log.get("format", "")
        audit_path = audit_log.get("path", "")

        if audit_destination:
            status = Status.PASS
            actual = (
                f"auditLog.destination={audit_destination!r}, "
                f"format={audit_format!r}, path={audit_path!r}"
            )
        else:
            # Audit logging is Enterprise-only — warn rather than fail for Community Edition
            status = Status.WARN
            actual = (
                "security.auditLog.destination not configured "
                "(MongoDB Enterprise required for native audit logging)"
            )

        return CheckResult(
            check_id="MO-LOG-001",
            title="MongoDB audit logging must be enabled (Enterprise feature)",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="6.1",
            cis_id="draft-6.1",
            fedramp_control="AU-2",
            nist_800_53_controls=["AU-2", "AU-12", "AU-3"],
            description=(
                "MongoDB Enterprise supports audit logging that captures database operations, "
                "authentication events, and administrative actions. "
                "This is required for regulated environments."
            ),
            rationale=(
                "Audit logs provide the evidence needed to detect unauthorized access, "
                "investigate security incidents, and demonstrate compliance. "
                "NIST SP 800-53 AU-2 requires that organizations determine what events "
                "need to be audited. FedRAMP requires comprehensive audit logging."
            ),
            actual=actual,
            expected="security.auditLog.destination=file or syslog",
            remediation=(
                "For MongoDB Enterprise, configure audit logging in mongod.conf: "
                "security:\\n  auditLog:\\n    destination: file\\n"
                "    format: JSON\\n    path: /var/log/mongodb/audit.json "
                "For Community Edition, implement external audit logging via application layer "
                "or use MongoDB Atlas which provides built-in auditing."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/core/auditing/",
                "https://www.mongodb.com/docs/manual/tutorial/configure-audit-filters/",
                "CIS MongoDB Container Benchmark v1.0 §6.1",
                "NIST SP 800-53 Rev 5 AU-2",
            ],
            category="Logging",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.security.auditLog",
                    {
                        "destination": audit_destination,
                        "format": audit_format,
                        "path": audit_path,
                    },
                    cmd,
                )
            ],
        )

    def _check_syslog_destination(self, opts: dict) -> CheckResult:
        """MO-LOG-002: systemLog destination configured."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-LOG-002",
                title="MongoDB systemLog destination must be explicitly configured",
                status=Status.ERROR,
                severity=Severity.MEDIUM,
                benchmark_control_id="6.2",
                cis_id="draft-6.2",
                fedramp_control="AU-3",
                nist_800_53_controls=["AU-3", "AU-9"],
                description="Could not evaluate systemLog configuration — getCmdLineOpts unavailable.",
                rationale="Logs must be directed to a persistent, auditable destination.",
                actual="getCmdLineOpts unavailable",
                expected="systemLog.destination=file or syslog",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#systemlog-options"],
                category="Logging",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        system_log = parsed.get("systemLog", {})

        log_destination = system_log.get("destination", "")
        log_path = system_log.get("path", "")
        log_append = system_log.get("logAppend", False)
        quiet = system_log.get("quiet", False)

        issues = []
        if not log_destination:
            issues.append("systemLog.destination not configured (logs may go to stdout only)")
        if quiet:
            issues.append("systemLog.quiet=true (reduced log verbosity)")

        if not issues and log_destination:
            status = Status.PASS
            actual = f"destination={log_destination!r}, path={log_path!r}, append={log_append}"
        elif log_destination and issues:
            status = Status.WARN
            actual = "; ".join(issues)
        else:
            status = Status.WARN
            actual = "; ".join(issues) if issues else "systemLog.destination not configured"

        return CheckResult(
            check_id="MO-LOG-002",
            title="MongoDB systemLog destination must be explicitly configured",
            status=status,
            severity=Severity.MEDIUM,
            benchmark_control_id="6.2",
            cis_id="draft-6.2",
            fedramp_control="AU-3",
            nist_800_53_controls=["AU-3", "AU-9"],
            description=(
                "MongoDB's systemLog must be directed to a file or syslog destination. "
                "Log append mode should be enabled to preserve log history. "
                "Quiet mode should be disabled to ensure sufficient detail."
            ),
            rationale=(
                "Logs directed only to stdout in containers may be lost after container restart. "
                "A configured log destination ensures log persistence and enables centralized "
                "log management. NIST SP 800-53 AU-3 requires audit record content to be "
                "sufficient for reconstructing events."
            ),
            actual=actual,
            expected="systemLog.destination=file, logAppend=true, quiet=false",
            remediation=(
                "Configure systemLog in mongod.conf: "
                "systemLog:\\n  destination: file\\n"
                "  path: /var/log/mongodb/mongod.log\\n"
                "  logAppend: true\\n"
                "  quiet: false"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#systemlog-options",
                "CIS MongoDB Container Benchmark v1.0 §6.2",
                "NIST SP 800-53 Rev 5 AU-3",
            ],
            category="Logging",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.systemLog",
                    {
                        "destination": log_destination,
                        "path": log_path,
                        "logAppend": log_append,
                        "quiet": quiet,
                    },
                    cmd,
                )
            ],
        )

    def _check_verbose_logging(self, opts: dict) -> CheckResult:
        """MO-LOG-003: Verbose logging for security events."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-LOG-003",
                title="MongoDB log verbosity must be sufficient for security event detection",
                status=Status.ERROR,
                severity=Severity.MEDIUM,
                benchmark_control_id="6.3",
                cis_id="draft-6.3",
                fedramp_control="AU-12",
                nist_800_53_controls=["AU-12", "AU-2"],
                description="Could not evaluate log verbosity — getCmdLineOpts unavailable.",
                rationale="Insufficient log verbosity prevents detection of security events.",
                actual="getCmdLineOpts unavailable",
                expected="systemLog.verbosity >= 0 with appropriate component settings",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/log-messages/"],
                category="Logging",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        system_log = parsed.get("systemLog", {})

        verbosity = system_log.get("verbosity", 0)
        quiet = system_log.get("quiet", False)

        # Get component-level verbosity
        component = system_log.get("component", {})
        access_verbosity = component.get("accessControl", {}).get("verbosity", -1)
        command_verbosity = component.get("command", {}).get("verbosity", -1)

        try:
            verbosity_int = int(verbosity)
        except (TypeError, ValueError):
            verbosity_int = 0

        # quiet mode severely reduces logging
        if quiet:
            status = Status.FAIL
            actual = "systemLog.quiet=true (security events may not be logged)"
        elif verbosity_int < 0:
            status = Status.WARN
            actual = f"systemLog.verbosity={verbosity} (may be insufficient for security events)"
        else:
            status = Status.PASS
            actual = (
                f"verbosity={verbosity}, quiet={quiet}, "
                f"accessControl.verbosity={access_verbosity}, command.verbosity={command_verbosity}"
            )

        return CheckResult(
            check_id="MO-LOG-003",
            title="MongoDB log verbosity must be sufficient for security event detection",
            status=status,
            severity=Severity.MEDIUM,
            benchmark_control_id="6.3",
            cis_id="draft-6.3",
            fedramp_control="AU-12",
            nist_800_53_controls=["AU-12", "AU-2"],
            description=(
                "MongoDB's log verbosity must be configured to capture authentication failures, "
                "access control events, and administrative operations. "
                "Quiet mode must be disabled."
            ),
            rationale=(
                "Insufficient log verbosity prevents detection of brute force attacks, "
                "unauthorized access attempts, and privilege escalation. "
                "NIST SP 800-53 AU-12 requires the IS to generate audit records for "
                "events defined in AU-2. Quiet mode suppresses many such events."
            ),
            actual=actual,
            expected="systemLog.quiet=false, verbosity >= 0",
            remediation=(
                "Configure adequate log verbosity in mongod.conf: "
                "systemLog:\\n  quiet: false\\n  verbosity: 0\\n"
                "  component:\\n    accessControl:\\n      verbosity: 1\\n"
                "    command:\\n      verbosity: 1"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/log-messages/",
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#systemlog-options",
                "CIS MongoDB Container Benchmark v1.0 §6.3",
                "NIST SP 800-53 Rev 5 AU-12",
            ],
            category="Logging",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.systemLog",
                    {"verbosity": verbosity, "quiet": quiet, "component": component},
                    cmd,
                )
            ],
        )

    def _check_log_rotation(self, opts: dict) -> CheckResult:
        """MO-LOG-004: Log rotation configured."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-LOG-004",
                title="MongoDB log rotation must be configured",
                status=Status.ERROR,
                severity=Severity.LOW,
                benchmark_control_id="6.4",
                cis_id="draft-6.4",
                fedramp_control="AU-11",
                nist_800_53_controls=["AU-11", "AU-9"],
                description="Could not evaluate log rotation configuration — getCmdLineOpts unavailable.",
                rationale="Log rotation prevents disk exhaustion and ensures log availability.",
                actual="getCmdLineOpts unavailable",
                expected="systemLog.logRotate configured",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#systemlog-options"],
                category="Logging",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        system_log = parsed.get("systemLog", {})

        log_destination = system_log.get("destination", "")
        log_rotate = system_log.get("logRotate", "")
        rotate_size = system_log.get("logRotateSizeThreshold", 0)

        # If not logging to file, rotation is not applicable in the same way
        if log_destination == "syslog":
            return CheckResult(
                check_id="MO-LOG-004",
                title="MongoDB log rotation must be configured",
                status=Status.SKIP,
                severity=Severity.INFO,
                benchmark_control_id="6.4",
                cis_id="draft-6.4",
                fedramp_control="AU-11",
                nist_800_53_controls=["AU-11", "AU-9"],
                description="Logging to syslog — log rotation handled by syslog daemon.",
                rationale="When using syslog destination, rotation is managed by rsyslog/syslog-ng.",
                actual="systemLog.destination=syslog (rotation managed by syslog daemon)",
                expected="N/A — managed by syslog configuration",
                remediation="Configure log rotation in rsyslog/syslog-ng as appropriate.",
                references=["https://www.mongodb.com/docs/manual/reference/configuration-options/#systemlog-options"],
                category="Logging",
                evidence_type="runtime-config",
                evidence=[
                    self.evidence("getCmdLineOpts.parsed.systemLog.destination", log_destination, cmd)
                ],
            )

        if log_rotate or rotate_size:
            status = Status.PASS
            actual = f"logRotate={log_rotate!r}, logRotateSizeThreshold={rotate_size}"
        elif log_destination == "file":
            status = Status.WARN
            actual = (
                "Logging to file but logRotate/logRotateSizeThreshold not configured "
                "(rely on external log rotation tool)"
            )
        else:
            status = Status.WARN
            actual = "Log rotation not explicitly configured"

        return CheckResult(
            check_id="MO-LOG-004",
            title="MongoDB log rotation must be configured",
            status=status,
            severity=Severity.LOW,
            benchmark_control_id="6.4",
            cis_id="draft-6.4",
            fedramp_control="AU-11",
            nist_800_53_controls=["AU-11", "AU-9"],
            description=(
                "MongoDB log files must be rotated to prevent disk exhaustion and to "
                "ensure log availability. Log rotation can be configured natively or "
                "via external tools like logrotate."
            ),
            rationale=(
                "Unrotated log files can grow indefinitely, leading to disk exhaustion "
                "which may cause MongoDB to halt. Log rotation also ensures logs are "
                "archived and available for audit. NIST SP 800-53 AU-11 requires log "
                "retention and availability for a defined period."
            ),
            actual=actual,
            expected="systemLog.logRotate configured or external logrotate in use",
            remediation=(
                "Configure log rotation in mongod.conf: "
                "systemLog:\\n  logRotate: reopen "
                "Or configure external log rotation with logrotate: "
                "/var/log/mongodb/*.log { daily rotate 30 compress missingok sharedscripts "
                "postrotate kill -SIGUSR1 $(cat /var/run/mongodb/mongod.pid) endscript }"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/configuration-options/#systemlog-options",
                "https://www.mongodb.com/docs/manual/tutorial/rotate-log-files/",
                "CIS MongoDB Container Benchmark v1.0 §6.4",
                "NIST SP 800-53 Rev 5 AU-11",
            ],
            category="Logging",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.systemLog.logRotate",
                    {
                        "logRotate": log_rotate,
                        "logRotateSizeThreshold": rotate_size,
                        "destination": log_destination,
                    },
                    cmd,
                )
            ],
        )
