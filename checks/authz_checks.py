"""Authorization checks for MongoDB (MO-AUTHZ-001 through MO-AUTHZ-004).

References:
  CIS MongoDB Container Benchmark v1.0
  NIST SP 800-53 Rev 5: AC-3, AC-6
  NIST SP 800-171 Rev 2: 3.1.1, 3.1.2, 3.1.5
"""
from .base import BaseChecker, CheckResult, Severity, Status

# Roles that indicate overly broad privilege
_SUPERUSER_ROLES = frozenset({"root", "__system"})
# Roles that are broad but may be legitimately required for admins
_ADMIN_ROLES = frozenset({
    "userAdminAnyDatabase",
    "dbAdminAnyDatabase",
    "readWriteAnyDatabase",
    "clusterAdmin",
    "clusterManager",
    "clusterMonitor",
    "hostManager",
    "backup",
    "restore",
})


class MongoAuthzChecker(BaseChecker):
    """Authorization and privilege checks via getUsers and getRoles."""

    def run(self) -> list[CheckResult]:
        opts = self.runner.get_cmd_line_opts()
        users = self.runner.get_users()
        roles = self.runner.get_roles()
        results = []
        results.append(self._check_no_root_for_apps(users, opts))
        results.append(self._check_app_accounts_no_root(users, opts))
        results.append(self._check_custom_roles_least_privilege(roles, opts))
        results.append(self._check_no_useradmin_for_apps(users, opts))
        return results

    def _check_no_root_for_apps(self, users: list[dict], opts: dict) -> CheckResult:
        """MO-AUTHZ-001: Least privilege — no users with root role except admins."""
        cmd = "db.getUsers({showCredentials: true})"

        if not opts and not users:
            return CheckResult(
                check_id="MO-AUTHZ-001",
                title="Least privilege — root role restricted to administrators only",
                status=Status.ERROR,
                severity=Severity.HIGH,
                benchmark_control_id="5.1",
                cis_id="draft-5.1",
                fedramp_control="AC-6",
                nist_800_53_controls=["AC-6", "AC-3"],
                description="Could not evaluate user roles — connection unavailable.",
                rationale="The root role grants unrestricted access to all databases.",
                actual="getUsers unavailable",
                expected="Only designated admin accounts have root role",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/built-in-roles/#root"],
                category="Authorization",
                evidence_type="runtime-config",
                evidence=[self.evidence("getUsers", "unavailable", cmd)],
            )

        root_users = []
        for user in users:
            username = user.get("user", "<unknown>")
            db = user.get("db", "")
            roles = user.get("roles", [])
            user_ref = f"{username}@{db}"
            for role in roles:
                role_name = role.get("role", "") if isinstance(role, dict) else role
                if role_name in _SUPERUSER_ROLES:
                    root_users.append(user_ref)
                    break

        if not users:
            status = Status.WARN
            actual = "No users found — cannot verify role assignments"
        elif root_users:
            # Having root users is expected for admins — warn rather than fail
            status = Status.WARN
            actual = f"{len(root_users)} user(s) with root/__system role: {root_users[:5]}"
        else:
            status = Status.PASS
            actual = f"No users found with root/__system role ({len(users)} users checked)"

        return CheckResult(
            check_id="MO-AUTHZ-001",
            title="Least privilege — root role restricted to administrators only",
            status=status,
            severity=Severity.HIGH,
            benchmark_control_id="5.1",
            cis_id="draft-5.1",
            fedramp_control="AC-6",
            nist_800_53_controls=["AC-6", "AC-3", "AC-2"],
            description=(
                "The MongoDB root role grants unrestricted access to all resources. "
                "Only designated system administrators should be assigned this role, "
                "and only when absolutely necessary."
            ),
            rationale=(
                "Assigning the root role to non-administrative accounts violates the principle "
                "of least privilege. If any such account is compromised, the attacker gains "
                "full control over all databases. NIST SP 800-53 AC-6 requires users be "
                "granted only the privileges needed for their function."
            ),
            actual=actual,
            expected="root/__system roles assigned only to designated admin accounts",
            remediation=(
                "Review all users with root role: db.getUsers() "
                "For application accounts, assign minimal roles: readWrite, read. "
                "Remove root role from non-admin accounts: "
                "db.revokeRolesFromUser('<user>', [{role: 'root', db: 'admin'}])"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/built-in-roles/#root",
                "https://www.mongodb.com/docs/manual/core/authorization/",
                "CIS MongoDB Container Benchmark v1.0 §5.1",
                "NIST SP 800-53 Rev 5 AC-6",
            ],
            category="Authorization",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getUsers.root_role_assignments",
                    {"root_users": root_users, "total_users": len(users)},
                    cmd,
                )
            ],
        )

    def _check_app_accounts_no_root(self, users: list[dict], opts: dict) -> CheckResult:
        """MO-AUTHZ-002: No root role for application accounts."""
        cmd = "db.getUsers({showCredentials: true})"

        if not opts and not users:
            return CheckResult(
                check_id="MO-AUTHZ-002",
                title="Application service accounts must not have root or superuser roles",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="5.2",
                cis_id="draft-5.2",
                fedramp_control="AC-6",
                nist_800_53_controls=["AC-6", "AC-3"],
                description="Could not evaluate application account roles — connection unavailable.",
                rationale="Application service accounts with root access can exfiltrate all data.",
                actual="getUsers unavailable",
                expected="Application accounts have read/readWrite only",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/core/authorization/"],
                category="Authorization",
                evidence_type="runtime-config",
                evidence=[self.evidence("getUsers", "unavailable", cmd)],
            )

        # Identify accounts that look like application accounts (non-admin db, or specific naming)
        # Accounts in admin db with any-database roles are considered admin accounts
        # Accounts in non-admin db with superuser roles are application accounts with excess privilege
        app_accounts_with_root = []
        app_accounts_with_broad_roles = []

        for user in users:
            username = user.get("user", "<unknown>")
            user_db = user.get("db", "")
            user_roles = user.get("roles", [])
            user_ref = f"{username}@{user_db}"

            has_root = False
            has_broad_admin_role = False

            for role in user_roles:
                role_name = role.get("role", "") if isinstance(role, dict) else role
                role_db = role.get("db", "") if isinstance(role, dict) else ""

                if role_name in _SUPERUSER_ROLES:
                    has_root = True
                elif role_name in _ADMIN_ROLES:
                    has_broad_admin_role = True

            # If user is NOT in admin db and has root, it's likely an app account
            if user_db != "admin" and has_root:
                app_accounts_with_root.append(user_ref)
            # Users in non-admin databases with any-database roles
            elif user_db != "admin" and has_broad_admin_role:
                app_accounts_with_broad_roles.append(user_ref)

        if app_accounts_with_root:
            status = Status.FAIL
            actual = f"Non-admin accounts with root/superuser roles: {app_accounts_with_root}"
        elif app_accounts_with_broad_roles:
            status = Status.WARN
            actual = f"Non-admin accounts with broad admin roles: {app_accounts_with_broad_roles}"
        elif not users:
            status = Status.WARN
            actual = "No users found — cannot verify application account roles"
        else:
            status = Status.PASS
            actual = f"No application accounts found with excessive privilege ({len(users)} users checked)"

        return CheckResult(
            check_id="MO-AUTHZ-002",
            title="Application service accounts must not have root or superuser roles",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="5.2",
            cis_id="draft-5.2",
            fedramp_control="AC-6",
            nist_800_53_controls=["AC-6", "AC-3", "AC-2"],
            description=(
                "Application service accounts should have only the roles required for their "
                "function — typically readWrite on specific databases. They must not be "
                "assigned root, dbAdminAnyDatabase, or other superuser roles."
            ),
            rationale=(
                "Compromise of an application account with root access gives an attacker "
                "full control of all MongoDB data. Application accounts should follow "
                "least privilege to contain the blast radius of a compromise. "
                "NIST SP 800-53 AC-6(1) requires least privilege for all accounts."
            ),
            actual=actual,
            expected="Application accounts limited to readWrite or read on specific databases",
            remediation=(
                "Assign minimal roles to application accounts: "
                "db.createUser({user: 'app', pwd: passwordPrompt(), "
                "roles: [{role: 'readWrite', db: 'appdb'}]}) "
                "Remove excess roles: db.revokeRolesFromUser('<user>', [<roles>])"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/built-in-roles/",
                "https://www.mongodb.com/docs/manual/core/authorization/",
                "CIS MongoDB Container Benchmark v1.0 §5.2",
                "NIST SP 800-53 Rev 5 AC-6(1)",
            ],
            category="Authorization",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getUsers.app_account_roles",
                    {
                        "app_accounts_with_root": app_accounts_with_root,
                        "app_accounts_with_broad_roles": app_accounts_with_broad_roles,
                    },
                    cmd,
                )
            ],
        )

    def _check_custom_roles_least_privilege(self, roles: list[dict], opts: dict) -> CheckResult:
        """MO-AUTHZ-003: Custom roles follow least privilege."""
        cmd = "db.getRoles({showBuiltinRoles: false})"

        if not opts and not roles:
            return CheckResult(
                check_id="MO-AUTHZ-003",
                title="Custom roles must follow the principle of least privilege",
                status=Status.ERROR,
                severity=Severity.MEDIUM,
                benchmark_control_id="5.3",
                cis_id="draft-5.3",
                fedramp_control="AC-6",
                nist_800_53_controls=["AC-6", "AC-3"],
                description="Could not evaluate custom roles — connection unavailable.",
                rationale="Custom roles with broad privilege violate least privilege.",
                actual="getRoles unavailable",
                expected="Custom roles have scoped, minimal privileges",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/core/security-user-defined-roles/"],
                category="Authorization",
                evidence_type="runtime-config",
                evidence=[self.evidence("getRoles", "unavailable", cmd)],
            )

        if not roles:
            return CheckResult(
                check_id="MO-AUTHZ-003",
                title="Custom roles must follow the principle of least privilege",
                status=Status.PASS,
                severity=Severity.MEDIUM,
                benchmark_control_id="5.3",
                cis_id="draft-5.3",
                fedramp_control="AC-6",
                nist_800_53_controls=["AC-6", "AC-3"],
                description="No custom roles defined — no violations possible.",
                rationale="Custom roles with broad privilege violate least privilege.",
                actual="No custom roles defined",
                expected="Custom roles have scoped, minimal privileges",
                remediation="When creating custom roles, apply least privilege principles.",
                references=["https://www.mongodb.com/docs/manual/core/security-user-defined-roles/"],
                category="Authorization",
                evidence_type="runtime-config",
                evidence=[self.evidence("getRoles", "no custom roles", cmd)],
            )

        # Check for overly broad custom roles
        overly_broad = []
        for role in roles:
            role_name = role.get("role", "<unknown>")
            role_db = role.get("db", "")
            inherited_roles = role.get("inheritedRoles", [])
            privileges = role.get("privileges", [])

            # Check if the custom role inherits from superuser roles
            for inherited in inherited_roles:
                inherited_name = inherited.get("role", "") if isinstance(inherited, dict) else inherited
                if inherited_name in _SUPERUSER_ROLES:
                    overly_broad.append(f"{role_name}@{role_db} (inherits {inherited_name})")

            # Check if role has any-database actions
            for priv in privileges:
                resource = priv.get("resource", {}) if isinstance(priv, dict) else {}
                if resource.get("anyResource") is True:
                    overly_broad.append(f"{role_name}@{role_db} (anyResource privilege)")

        if overly_broad:
            status = Status.FAIL
            actual = f"Custom roles with excessive privilege: {overly_broad[:5]}"
        else:
            status = Status.PASS
            actual = f"{len(roles)} custom role(s) reviewed — no obvious least-privilege violations"

        return CheckResult(
            check_id="MO-AUTHZ-003",
            title="Custom roles must follow the principle of least privilege",
            status=status,
            severity=Severity.MEDIUM,
            benchmark_control_id="5.3",
            cis_id="draft-5.3",
            fedramp_control="AC-6",
            nist_800_53_controls=["AC-6", "AC-3"],
            description=(
                "Custom MongoDB roles must be scoped to the minimum privileges required. "
                "Roles inheriting from root or using anyResource should be reviewed."
            ),
            rationale=(
                "Custom roles that inherit broad built-in roles or use anyResource privilege "
                "effectively grant superuser access to all accounts holding that role. "
                "NIST SP 800-53 AC-6 requires privileges to be scoped to specific functions."
            ),
            actual=actual,
            expected="All custom roles scoped to specific databases and minimum required actions",
            remediation=(
                "Review each custom role's privileges and inherited roles. "
                "Remove anyResource privileges and superuser inheritance. "
                "Scope roles to specific databases: {resource: {db: 'appdb', collection: ''}, actions: [...]}"
            ),
            references=[
                "https://www.mongodb.com/docs/manual/core/security-user-defined-roles/",
                "CIS MongoDB Container Benchmark v1.0 §5.3",
                "NIST SP 800-53 Rev 5 AC-6",
            ],
            category="Authorization",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getRoles.custom_roles",
                    {
                        "total_custom_roles": len(roles),
                        "overly_broad": overly_broad,
                        "role_names": [r.get("role") for r in roles[:10]],
                    },
                    cmd,
                )
            ],
        )

    def _check_no_useradmin_for_apps(self, users: list[dict], opts: dict) -> CheckResult:
        """MO-AUTHZ-004: Built-in roles used appropriately — no userAdminAnyDatabase for app accounts."""
        cmd = "db.getUsers({showCredentials: true})"

        if not opts and not users:
            return CheckResult(
                check_id="MO-AUTHZ-004",
                title="userAdminAnyDatabase role must not be assigned to application accounts",
                status=Status.ERROR,
                severity=Severity.CRITICAL,
                benchmark_control_id="5.4",
                cis_id="draft-5.4",
                fedramp_control="AC-6",
                nist_800_53_controls=["AC-6", "AC-5"],
                description="Could not evaluate userAdmin role assignments — connection unavailable.",
                rationale="userAdminAnyDatabase allows privilege escalation to any database.",
                actual="getUsers unavailable",
                expected="No application accounts with userAdminAnyDatabase",
                remediation="Verify MongoDB connectivity and re-run audit.",
                references=["https://www.mongodb.com/docs/manual/reference/built-in-roles/#userAdminAnyDatabase"],
                category="Authorization",
                evidence_type="runtime-config",
                evidence=[self.evidence("getUsers", "unavailable", cmd)],
            )

        # Find users with userAdminAnyDatabase that are likely app accounts
        # (heuristic: users not in admin db, or users in admin db with non-admin-sounding names)
        suspicious_useradmin = []
        total_with_useradmin = []

        for user in users:
            username = user.get("user", "<unknown>")
            user_db = user.get("db", "")
            user_roles = user.get("roles", [])
            user_ref = f"{username}@{user_db}"

            for role in user_roles:
                role_name = role.get("role", "") if isinstance(role, dict) else role
                if role_name in ("userAdminAnyDatabase", "dbAdminAnyDatabase"):
                    total_with_useradmin.append(user_ref)
                    # Flag if not in admin db
                    if user_db != "admin":
                        suspicious_useradmin.append(user_ref)
                    break

        if suspicious_useradmin:
            status = Status.FAIL
            actual = f"Non-admin db accounts with userAdminAnyDatabase: {suspicious_useradmin}"
        elif len(total_with_useradmin) > 3:
            status = Status.WARN
            actual = f"{len(total_with_useradmin)} accounts with userAdmin/dbAdmin roles — review for necessity"
        elif total_with_useradmin:
            status = Status.PASS
            actual = f"{len(total_with_useradmin)} admin account(s) with userAdminAnyDatabase (in admin db)"
        else:
            status = Status.PASS
            actual = f"No accounts with userAdminAnyDatabase ({len(users)} users checked)"

        return CheckResult(
            check_id="MO-AUTHZ-004",
            title="userAdminAnyDatabase role must not be assigned to application accounts",
            status=status,
            severity=Severity.CRITICAL,
            benchmark_control_id="5.4",
            cis_id="draft-5.4",
            fedramp_control="AC-6",
            nist_800_53_controls=["AC-6", "AC-5"],
            description=(
                "The userAdminAnyDatabase role allows the holder to create and modify users "
                "in any database, effectively enabling privilege escalation. "
                "This role must be restricted to dedicated human administrator accounts."
            ),
            rationale=(
                "userAdminAnyDatabase is functionally equivalent to a superuser role — "
                "its holder can grant any privilege to any user on any database. "
                "Assigning this to application service accounts creates a direct path "
                "for privilege escalation. NIST SP 800-53 AC-5 requires separation of duties."
            ),
            actual=actual,
            expected="userAdminAnyDatabase assigned only to dedicated admin accounts in admin db",
            remediation=(
                "Remove userAdminAnyDatabase from application accounts: "
                "db.revokeRolesFromUser('<user>', [{role: 'userAdminAnyDatabase', db: 'admin'}]) "
                "Assign appropriate minimum roles instead."
            ),
            references=[
                "https://www.mongodb.com/docs/manual/reference/built-in-roles/#userAdminAnyDatabase",
                "https://www.mongodb.com/docs/manual/core/authorization/",
                "CIS MongoDB Container Benchmark v1.0 §5.4",
                "NIST SP 800-53 Rev 5 AC-5, AC-6",
            ],
            category="Authorization",
            evidence_type="runtime-config",
            evidence=[
                self.evidence(
                    "getUsers.userAdminAnyDatabase_assignments",
                    {
                        "total_with_useradmin": total_with_useradmin,
                        "suspicious_useradmin": suspicious_useradmin,
                    },
                    cmd,
                )
            ],
        )
