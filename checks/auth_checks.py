"""Authentication checks for MongoDB (MO-AUTH-001 through MO-AUTH-005).

References:
  CIS MongoDB Benchmark (community draft)
  NIST SP 800-53 Rev 5: IA-2, IA-5, AC-6
  NIST SP 800-171 Rev 2: 3.5.1, 3.5.2, 3.5.3
"""
from .base import BaseChecker, CheckResult, Severity, Status


class MongoAuthChecker(BaseChecker):
    """Authentication posture checks via getCmdLineOpts and getUsers."""

    def run(self) -> list[CheckResult]:
        opts = self.runner.get_cmd_line_opts()
        users = self.runner.get_users()

        results = []
        results.append(self._check_auth_enabled(opts))
        results.append(self._check_scram_sha256(users, opts))
        results.append(self._check_keyfile_or_x509(opts))
        results.append(self._check_admin_secured(users, opts))
        results.append(self._check_rbac_enabled(opts))
        return results

    def _check_auth_enabled(self, opts: dict) -> CheckResult:
        """MO-AUTH-001: Authentication must be enabled."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-AUTH-001",
                title="MongoDB authentication must be enabled",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="2.1",
                cis_id="draft-2.1",
                fedramp_control="IA-2",
                nist_800_53_controls=["IA-2", "IA-5", "AC-6"],
                description="Authentication status could not be determined — getCmdLineOpts unavailable.",
                rationale=(
                    "Without authentication, any network-reachable client can read and modify "
                    "all data. Regulated environments require proof of mandatory access controls."
                ),
                actual="getCmdLineOpts unavailable",
                expected="security.authorization=enabled or --auth flag",
                remediation=(
                    "Start mongod with --auth flag or set security.authorization: enabled "
                    "in mongod.conf. Verify credentials are correct for this audit."
                ),
                references=[
                    "https://www.mongodb.com/docs/manual/tutorial/enable-authentication/",
                    "CIS MongoDB Container Benchmark v1.0 §2.1",
                ],
                category="Authentication",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        argv = opts.get("argv", [])

        security = parsed.get("security", {})
        authorization = security.get("authorization", "")
        auth_enabled = authorization == "enabled"

        # Check if --noauth flag is present (explicitly disables auth)
        noauth_present = "--noauth" in argv

        if noauth_present:
            status = Status.FAIL
            actual = "--noauth flag present (authentication disabled)"
        elif auth_enabled:
            status = Status.PASS
            actual = "security.authorization=enabled"
        else:
            # Not explicitly enabled — warn, as it may be implicitly required
            status = Status.FAIL
            actual = f"security.authorization={authorization!r} (not 'enabled')"

        return CheckResult(
            check_id="MO-AUTH-001",
            title="MongoDB authentication must be enabled",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="2.1",
            cis_id="draft-2.1",
            fedramp_control="IA-2",
            nist_800_53_controls=["IA-2", "IA-5", "AC-6"],
            description=(
                "MongoDB must be started with --auth or security.authorization: enabled "
                "to enforce credential-based access control on all connections."
            ),
            rationale=(
                "Running MongoDB without authentication allows any client with network access "
                "to read, write, and delete all data. This is incompatible with any security "
                "framework including NIST SP 800-53 IA-2 (Identification and Authentication)."
            ),
            actual=actual,
            expected="security.authorization=enabled and --noauth absent",
            remediation=(
                "Add 'security:\\n  authorization: enabled' to mongod.conf and restart. "
                "Alternatively pass --auth to mongod at startup. "
                "Create administrative user accounts before enabling authentication."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/tutorial/enable-authentication/",
                "CIS MongoDB Container Benchmark v1.0 §2.1",
                "NIST SP 800-53 Rev 5 IA-2",
            ],
            category="Authentication",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.security.authorization",
                    {"authorization": authorization, "argv_noauth": noauth_present},
                    cmd,
                )
            ],
        )

    def _check_scram_sha256(self, users: list[dict], opts: dict) -> CheckResult:
        """MO-AUTH-002: SCRAM-SHA-256 required (not SCRAM-SHA-1 only)."""
        cmd = "db.getUsers({showCredentials: true})"

        if not opts:
            return CheckResult(
                check_id="MO-AUTH-002",
                title="SCRAM-SHA-256 authentication mechanism required",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="2.2",
                cis_id="draft-2.2",
                fedramp_control="IA-5",
                nist_800_53_controls=["IA-5", "SC-13"],
                description="Could not evaluate SCRAM mechanism — connection unavailable.",
                rationale=(
                    "SCRAM-SHA-1 is considered weaker than SCRAM-SHA-256. Regulated environments "
                    "should use the strongest available authentication mechanism."
                ),
                actual="getUsers unavailable",
                expected="All users use SCRAM-SHA-256",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=[
                    "https://www.mongodb.com/docs/manual/core/security-scram/",
                    "CIS MongoDB Container Benchmark v1.0 §2.2",
                ],
                category="Authentication",
                evidence_type="runtime-config",
                evidence=[self.evidence("getUsers", "unavailable", cmd)],
            )

        # Check for users that only have SCRAM-SHA-1 credentials (not SCRAM-SHA-256)
        sha1_only_users = []
        has_sha256_users = []

        for user in users:
            creds = user.get("credentials", {})
            mechanisms = list(creds.keys())
            username = user.get("user", "<unknown>")
            db = user.get("db", "")
            user_ref = f"{username}@{db}"

            has_sha1 = "SCRAM-SHA-1" in mechanisms
            has_sha256 = "SCRAM-SHA-256" in mechanisms

            if has_sha1 and not has_sha256:
                sha1_only_users.append(user_ref)
            elif has_sha256:
                has_sha256_users.append(user_ref)

        if sha1_only_users:
            status = Status.FAIL
            actual = f"Users with SCRAM-SHA-1 only: {sha1_only_users}"
        elif not users:
            status = Status.WARN
            actual = "No users found — authentication mechanism cannot be verified"
        else:
            status = Status.PASS
            actual = f"All {len(has_sha256_users)} checked user(s) have SCRAM-SHA-256"

        return CheckResult(
            check_id="MO-AUTH-002",
            title="SCRAM-SHA-256 authentication mechanism required",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="2.2",
            cis_id="draft-2.2",
            fedramp_control="IA-5",
            nist_800_53_controls=["IA-5", "SC-13"],
            description=(
                "MongoDB user accounts should use SCRAM-SHA-256 as their authentication "
                "mechanism. SCRAM-SHA-1 is deprecated and considered weaker."
            ),
            rationale=(
                "SCRAM-SHA-256 uses SHA-256 as the hash function, providing stronger "
                "cryptographic guarantees than SCRAM-SHA-1 which uses SHA-1 (deprecated). "
                "NIST SP 800-53 IA-5 requires the use of strong authentication mechanisms."
            ),
            actual=actual,
            expected="All users configured with SCRAM-SHA-256 mechanism",
            remediation=(
                "Update user authentication to SCRAM-SHA-256: "
                "db.updateUser('<username>', {mechanisms: ['SCRAM-SHA-256'], pwd: '<password>'}) "
                "Set scramIterationCount in security.authMechanisms. "
                "Remove SCRAM-SHA-1 from authenticationMechanisms server parameter."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/core/security-scram/",
                "CIS MongoDB Container Benchmark v1.0 §2.2",
                "NIST SP 800-53 Rev 5 IA-5(1)",
            ],
            category="Authentication",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getUsers.credentials",
                    {"sha1_only_users": sha1_only_users, "sha256_users_count": len(has_sha256_users)},
                    cmd,
                )
            ],
        )

    def _check_keyfile_or_x509(self, opts: dict) -> CheckResult:
        """MO-AUTH-003: keyFile or x.509 for replica set members."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-AUTH-003",
                title="Replica set members must use keyFile or x.509 for inter-member authentication",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="2.3",
                cis_id="draft-2.3",
                fedramp_control="IA-3",
                nist_800_53_controls=["IA-3", "SC-8"],
                description="Could not evaluate inter-member authentication — getCmdLineOpts unavailable.",
                rationale=(
                    "Replica set members must authenticate to each other to prevent unauthorized "
                    "nodes from joining the replica set."
                ),
                actual="getCmdLineOpts unavailable",
                expected="security.keyFile configured or clusterAuthMode=x509",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=[
                    "https://www.mongodb.com/docs/manual/core/security-internal-authentication/",
                ],
                category="Authentication",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        security = parsed.get("security", {})
        replication = parsed.get("replication", {})

        key_file = security.get("keyFile", "")
        cluster_auth_mode = security.get("clusterAuthMode", "")
        replica_set_name = replication.get("replSetName", "")

        # If not in a replica set, this check is not applicable
        if not replica_set_name:
            return CheckResult(
                check_id="MO-AUTH-003",
                title="Replica set members must use keyFile or x.509 for inter-member authentication",
                status=Status.SKIP,
                severity=Severity.INFO,
                benchmark_control_id="2.3",
                cis_id="draft-2.3",
                fedramp_control="IA-3",
                nist_800_53_controls=["IA-3", "SC-8"],
                description="This instance is not configured as a replica set member — check not applicable.",
                rationale="Inter-member authentication controls apply only to replica set deployments.",
                actual="replSetName not configured (standalone instance)",
                expected="N/A — not a replica set",
                remediation="If deploying as a replica set, configure keyFile or x.509 before adding members.",
                references=[
                    "https://www.mongodb.com/docs/manual/core/security-internal-authentication/",
                ],
                category="Authentication",
                evidence_type="runtime-config",
                evidence=[
                    self.evidence(
                        "getCmdLineOpts.parsed.replication",
                        {"replSetName": replica_set_name},
                        cmd,
                    )
                ],
            )

        has_keyfile = bool(key_file)
        has_x509 = cluster_auth_mode in ("x509", "sendX509", "sendKeyFile")

        if has_keyfile or has_x509:
            status = Status.PASS
            actual = f"keyFile={key_file!r}, clusterAuthMode={cluster_auth_mode!r}"
        else:
            status = Status.FAIL
            actual = f"keyFile={key_file!r}, clusterAuthMode={cluster_auth_mode!r} (neither configured)"

        return CheckResult(
            check_id="MO-AUTH-003",
            title="Replica set members must use keyFile or x.509 for inter-member authentication",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="2.3",
            cis_id="draft-2.3",
            fedramp_control="IA-3",
            nist_800_53_controls=["IA-3", "SC-8"],
            description=(
                "MongoDB replica set members must authenticate to one another using either "
                "a shared keyFile or x.509 certificates (clusterAuthMode=x509)."
            ),
            rationale=(
                "Without inter-member authentication, an attacker who can reach the replica set "
                "port can join as a member and gain full read/write access. "
                "NIST SP 800-53 IA-3 requires device identification and authentication."
            ),
            actual=actual,
            expected="security.keyFile configured or security.clusterAuthMode=x509",
            remediation=(
                "Generate a keyFile: openssl rand -base64 756 > /etc/mongodb/keyfile && chmod 400 /etc/mongodb/keyfile "
                "Add to mongod.conf: security:\\n  keyFile: /etc/mongodb/keyfile "
                "Or use x.509: security:\\n  clusterAuthMode: x509"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/core/security-internal-authentication/",
                "https://www.mongodb.com/docs/manual/tutorial/configure-x509-member-authentication/",
                "CIS MongoDB Container Benchmark v1.0 §2.3",
            ],
            category="Authentication",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.security",
                    {
                        "keyFile": key_file,
                        "clusterAuthMode": cluster_auth_mode,
                        "replSetName": replica_set_name,
                    },
                    cmd,
                )
            ],
        )

    def _check_admin_secured(self, users: list[dict], opts: dict) -> CheckResult:
        """MO-AUTH-004: Default admin account secured."""
        cmd = "db.getUsers({showCredentials: true})"

        if not opts:
            return CheckResult(
                check_id="MO-AUTH-004",
                title="Administrative accounts must be secured with credentials",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="2.4",
                cis_id="draft-2.4",
                fedramp_control="IA-5",
                nist_800_53_controls=["IA-5", "AC-2"],
                description="Could not evaluate admin accounts — connection unavailable.",
                rationale=(
                    "Administrative accounts without passwords allow unrestricted database access."
                ),
                actual="getUsers unavailable",
                expected="At least one admin user with credentials",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=[
                    "https://www.mongodb.com/docs/manual/tutorial/enable-authentication/",
                ],
                category="Authentication",
                evidence_type="runtime-config",
                evidence=[self.evidence("getUsers", "unavailable", cmd)],
            )

        # Look for users in admin db with administrative roles
        admin_users = [u for u in users if u.get("db") == "admin"]
        root_users = [
            u for u in admin_users
            if any(
                r.get("role") in ("root", "dbAdminAnyDatabase", "userAdminAnyDatabase", "__system")
                for r in u.get("roles", [])
            )
        ]

        if not admin_users:
            status = Status.FAIL
            actual = "No users found in admin database — authentication may be misconfigured"
        elif not root_users:
            # Admin db has users but none with elevated roles — check if auth is even on
            parsed = opts.get("parsed", {})
            security = parsed.get("security", {})
            authorization = security.get("authorization", "")
            if authorization != "enabled":
                status = Status.WARN
                actual = "Authentication not enforced — admin accounts not verifiable"
            else:
                status = Status.WARN
                actual = f"Admin DB has {len(admin_users)} user(s) but none with root/admin roles"
        else:
            # Check that admin users have credentials (SCRAM mechanisms present)
            users_without_creds = [
                u.get("user", "<unknown>")
                for u in root_users
                if not u.get("credentials", {})
            ]
            if users_without_creds:
                status = Status.FAIL
                actual = f"Admin users without credentials: {users_without_creds}"
            else:
                status = Status.PASS
                actual = f"{len(root_users)} administrative user(s) with credentials configured"

        return CheckResult(
            check_id="MO-AUTH-004",
            title="Administrative accounts must be secured with credentials",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="2.4",
            cis_id="draft-2.4",
            fedramp_control="IA-5",
            nist_800_53_controls=["IA-5", "AC-2", "AC-6"],
            description=(
                "At least one administrative user must be configured in the admin database "
                "with strong credentials before enabling authentication."
            ),
            rationale=(
                "Enabling authentication without a pre-configured admin user locks out all access. "
                "Administrative accounts without credentials are a critical security gap. "
                "NIST SP 800-53 IA-5 requires authenticator management for all accounts."
            ),
            actual=actual,
            expected="At least one admin user with SCRAM-SHA-256 credentials in admin db",
            remediation=(
                "Create an admin user before enabling authentication: "
                "use admin; db.createUser({user: 'admin', pwd: passwordPrompt(), "
                "roles: [{role: 'userAdminAnyDatabase', db: 'admin'}]})"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/tutorial/enable-authentication/",
                "https://www.mongodb.com/docs/manual/reference/built-in-roles/",
                "CIS MongoDB Container Benchmark v1.0 §2.4",
            ],
            category="Authentication",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getUsers.admin_db",
                    {
                        "admin_users_count": len(admin_users),
                        "root_users_count": len(root_users),
                        "user_names": [u.get("user") for u in admin_users[:10]],
                    },
                    cmd,
                )
            ],
        )

    def _check_rbac_enabled(self, opts: dict) -> CheckResult:
        """MO-AUTH-005: Role-based access control enabled."""
        cmd = "db.adminCommand({getCmdLineOpts: 1})"

        if not opts:
            return CheckResult(
                check_id="MO-AUTH-005",
                title="Role-based access control (RBAC) must be enabled",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="2.5",
                cis_id="draft-2.5",
                fedramp_control="AC-3",
                nist_800_53_controls=["AC-3", "AC-6"],
                description="Could not evaluate RBAC status — getCmdLineOpts unavailable.",
                rationale="RBAC is the primary access control mechanism in MongoDB.",
                actual="getCmdLineOpts unavailable",
                expected="security.authorization=enabled",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=[
                    "https://www.mongodb.com/docs/manual/core/authorization/",
                ],
                category="Authentication",
                evidence_type="runtime-config",
                evidence=[self.evidence("getCmdLineOpts", "unavailable", cmd)],
            )

        parsed = opts.get("parsed", {})
        argv = opts.get("argv", [])
        security = parsed.get("security", {})
        authorization = security.get("authorization", "")
        auth_enabled = authorization == "enabled"
        noauth_present = "--noauth" in argv

        if noauth_present or not auth_enabled:
            status = Status.FAIL
            actual = f"authorization={authorization!r}, noauth={noauth_present}"
        else:
            status = Status.PASS
            actual = "security.authorization=enabled (RBAC active)"

        return CheckResult(
            check_id="MO-AUTH-005",
            title="Role-based access control (RBAC) must be enabled",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="2.5",
            cis_id="draft-2.5",
            fedramp_control="AC-3",
            nist_800_53_controls=["AC-3", "AC-6", "AC-2"],
            description=(
                "MongoDB's role-based access control must be enabled via "
                "security.authorization=enabled in mongod.conf."
            ),
            rationale=(
                "RBAC is MongoDB's mechanism for enforcing least-privilege access. "
                "Without RBAC, any authenticated user has full access to all databases. "
                "NIST SP 800-53 AC-3 requires enforcement of approved authorizations."
            ),
            actual=actual,
            expected="security.authorization=enabled",
            remediation=(
                "Enable authorization in mongod.conf: "
                "security:\\n  authorization: enabled "
                "Ensure all users have been assigned appropriate roles before enabling."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/core/authorization/",
                "https://www.mongodb.com/docs/manual/reference/built-in-roles/",
                "CIS MongoDB Container Benchmark v1.0 §2.5",
                "NIST SP 800-53 Rev 5 AC-3",
            ],
            category="Authentication",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getCmdLineOpts.parsed.security.authorization",
                    {"authorization": authorization, "noauth_in_argv": noauth_present},
                    cmd,
                )
            ],
        )
