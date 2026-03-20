"""
Framework mapping data for mongo-stig-audit.

Provides NIST SP 800-171 Rev 2, CMMC 2.0, MITRE ATT&CK, and MITRE D3FEND
mappings for each MongoDB audit control (keyed by check_id).

Mapping rationale
-----------------
NIST 800-171 Rev 2 (110 controls / 14 families) — derived from the NIST
  SP 800-171 Rev 2 Appendix D cross-reference to NIST SP 800-53 Rev 4/5.

CMMC 2.0 levels:
  Level 1 — 17 "basic safeguarding" practices (subset of FAR 52.204-21 + 800-171)
  Level 2 — all 110 NIST SP 800-171 Rev 2 practices
  Level 3 — NIST SP 800-172 additions (24+ enhanced practices)

MITRE ATT&CK — Enterprise / Containers matrix; only techniques with a
  direct defensive relationship to the control are listed.

MITRE D3FEND — Defensive countermeasure knowledge graph (d3fend.mitre.org);
  only D3FEND techniques the control actively implements are listed.

Key 800-53 → 800-171 cross-references used:
  AC-2, AC-3, AC-5, AC-6  → 3.1.1, 3.1.2, 3.1.5, 3.1.6
  AU-2, AU-3, AU-11, AU-12 → 3.3.1, 3.3.2
  CM-6, CM-7              → 3.4.2, 3.4.6, 3.4.7
  IA-2, IA-3, IA-5        → 3.5.1, 3.5.2, 3.5.3
  SC-7, SC-8, SC-13, SC-28 → 3.13.1, 3.13.5, 3.13.8, 3.13.10, 3.13.16
  SI-2, RA-5              → 3.14.1, 3.14.6
"""

# ---------------------------------------------------------------------------
# Per-control framework data
# Key: check_id (string, must match checks/*.py)
# Value: dict with keys: nist_800_171, cmmc_level, mitre_attack, mitre_d3fend
# ---------------------------------------------------------------------------
FRAMEWORK_MAP: dict[str, dict] = {

    # ------------------------------------------------------------------ #
    # Section 2 – Authentication (via auth_checks.py)
    # ------------------------------------------------------------------ #

    "MO-AUTH-001": {
        # Authentication must be enabled (--auth / security.authorization=enabled)
        # 800-53: IA-2, IA-5 → 800-171: 3.5.1 (identify users), 3.5.2 (authenticate users)
        # 800-53: AC-6 → 800-171: 3.1.5 (least privilege)
        # CMMC L1: 3.5.1, 3.5.2 are Level 1 basic-safeguarding practices
        "nist_800_171": ["3.5.1", "3.5.2", "3.1.5"],
        "cmmc_level": 1,
        # T1078: Valid Accounts — no auth = zero barrier to database access
        # T1078.001: Default Accounts — MongoDB ships unauthenticated by default
        # T1110: Brute Force — absent auth makes credential attacks irrelevant
        "mitre_attack": ["T1078", "T1078.001", "T1110"],
        # D3-SPP: Strong Password Policy
        # D3-UAP: User Account Permissions
        "mitre_d3fend": ["D3-SPP", "D3-UAP"],
    },

    "MO-AUTH-002": {
        # SCRAM-SHA-256 required (not SCRAM-SHA-1 only)
        # 800-53: IA-5(1) → 800-171: 3.5.3 (use multifactor auth), 3.5.10 (store/transmit only cryptographic)
        # CMMC L2: 3.5.3 requires MFA for privileged accounts
        "nist_800_171": ["3.5.3", "3.5.10"],
        "cmmc_level": 2,
        # T1110: Brute Force — weak hash functions make offline attacks easier
        # T1552: Unsecured Credentials — weak credential hashing
        "mitre_attack": ["T1110", "T1552"],
        # D3-SPP: Strong Password Policy — SCRAM-SHA-256 enforces stronger auth
        "mitre_d3fend": ["D3-SPP"],
    },

    "MO-AUTH-003": {
        # keyFile or x.509 for replica set inter-member auth
        # 800-53: IA-3 → 800-171: 3.5.2 (authenticate devices/processes), SC-8 → 3.13.8
        # CMMC L2
        "nist_800_171": ["3.5.2", "3.13.8"],
        "cmmc_level": 2,
        # T1078: Valid Accounts — unauthorized nodes joining replica set
        # T1557: Adversary-in-the-Middle — unauth replication allows interception
        "mitre_attack": ["T1078", "T1557"],
        # D3-MH: Message Hardening — keyFile/x509 authenticates replication messages
        "mitre_d3fend": ["D3-MH"],
    },

    "MO-AUTH-004": {
        # Default admin account secured
        # 800-53: IA-5 → 800-171: 3.5.3 (use strong auth), AC-2 → 3.1.1
        # CMMC L1: 3.5.1, 3.5.2 basic safeguarding
        "nist_800_171": ["3.5.1", "3.5.2", "3.5.3"],
        "cmmc_level": 1,
        # T1078.001: Default Accounts — MongoDB default has no admin password
        # T1078: Valid Accounts — unsecured admin enables full access
        "mitre_attack": ["T1078", "T1078.001"],
        # D3-SPP: Strong Password Policy
        # D3-UAP: User Account Permissions
        "mitre_d3fend": ["D3-SPP", "D3-UAP"],
    },

    "MO-AUTH-005": {
        # Role-based access control enabled
        # 800-53: AC-3 → 800-171: 3.1.1, 3.1.2, AC-6 → 3.1.5
        # CMMC L1: 3.1.1, 3.1.2 are Level 1 practices
        "nist_800_171": ["3.1.1", "3.1.2", "3.1.5"],
        "cmmc_level": 1,
        # T1078: Valid Accounts — without RBAC, any auth'd user has full access
        # T1068: Exploitation for Privilege Escalation — RBAC limits blast radius
        "mitre_attack": ["T1078", "T1068"],
        # D3-RBAC: Role-Based Access Control
        # D3-UAP: User Account Permissions
        "mitre_d3fend": ["D3-RBAC", "D3-UAP"],
    },

    # ------------------------------------------------------------------ #
    # Section 3 – Encryption (via encryption_checks.py)
    # ------------------------------------------------------------------ #

    "MO-ENC-001": {
        # TLS required for client connections
        # 800-53: SC-8 → 800-171: 3.13.8 (cryptographic mechanisms for data in transit)
        # CMMC L2
        "nist_800_171": ["3.13.8"],
        "cmmc_level": 2,
        # T1040: Network Sniffing — TLS prevents credential/data interception
        # T1557: Adversary-in-the-Middle — TLS prevents MITM
        "mitre_attack": ["T1040", "T1557"],
        # D3-ET: Encrypted Tunnels — TLS for in-transit protection
        # D3-MH: Message Hardening
        "mitre_d3fend": ["D3-ET", "D3-MH"],
    },

    "MO-ENC-002": {
        # TLS for replica set inter-member communication
        # 800-53: SC-8 → 800-171: 3.13.8
        # CMMC L2
        "nist_800_171": ["3.13.8"],
        "cmmc_level": 2,
        # T1040: Network Sniffing — unencrypted replication exposes all writes
        "mitre_attack": ["T1040"],
        # D3-ET: Encrypted Tunnels
        "mitre_d3fend": ["D3-ET"],
    },

    "MO-ENC-003": {
        # Strong TLS cipher suites (TLS 1.2+ minimum)
        # 800-53: SC-13 → 800-171: 3.13.10 (employ FIPS-validated cryptography)
        # CMMC L2
        "nist_800_171": ["3.13.10"],
        "cmmc_level": 2,
        # T1040: Network Sniffing — weak ciphers reduce TLS security
        # T1557: Adversary-in-the-Middle — weak ciphers enable downgrade attacks
        "mitre_attack": ["T1040", "T1557"],
        # D3-ET: Encrypted Tunnels
        # D3-ACH: Application Configuration Hardening
        "mitre_d3fend": ["D3-ET", "D3-ACH"],
    },

    "MO-ENC-004": {
        # TLS CA certificate validation
        # 800-53: SC-8, IA-3 → 800-171: 3.13.8, 3.5.2
        # CMMC L2
        "nist_800_171": ["3.13.8", "3.5.2"],
        "cmmc_level": 2,
        # T1557: Adversary-in-the-Middle — no CA validation enables MITM with forged certs
        "mitre_attack": ["T1557"],
        # D3-ET: Encrypted Tunnels
        # D3-MH: Message Hardening — CA validation authenticates peers
        "mitre_d3fend": ["D3-ET", "D3-MH"],
    },

    "MO-ENC-005": {
        # Encryption at rest
        # 800-53: SC-28 → 800-171: 3.13.16 (protect CUI at rest)
        # CMMC L2
        "nist_800_171": ["3.13.16"],
        "cmmc_level": 2,
        # T1005: Data from Local System — encryption at rest protects against disk access
        # T1025: Data from Removable Media — disk encryption limits physical media risk
        "mitre_attack": ["T1005", "T1025"],
        # D3-DAE: Data At-rest Encryption
        "mitre_d3fend": ["D3-DAE"],
    },

    # ------------------------------------------------------------------ #
    # Section 4 – Network Security (via network_checks.py)
    # ------------------------------------------------------------------ #

    "MO-NET-001": {
        # bindIP not 0.0.0.0
        # 800-53: SC-7 → 800-171: 3.13.1, 3.13.5
        # CMMC L1: 3.13.1 is Level 1
        "nist_800_171": ["3.13.1", "3.13.5"],
        "cmmc_level": 1,
        # T1133: External Remote Services — broad bind exposes MongoDB to unauthorized clients
        # T1190: Exploit Public-Facing Application — exposed MongoDB is a target
        "mitre_attack": ["T1133", "T1190"],
        # D3-NI: Network Isolation
        # D3-NTF: Network Traffic Filtering
        "mitre_d3fend": ["D3-NI", "D3-NTF"],
    },

    "MO-NET-002": {
        # Default port 27017 warning
        # 800-53: CM-7 → 800-171: 3.4.6 (least functionality)
        # CMMC L2
        "nist_800_171": ["3.4.6"],
        "cmmc_level": 2,
        # T1046: Network Service Discovery — default port is well-known and scanned
        "mitre_attack": ["T1046"],
        # D3-ACH: Application Configuration Hardening
        "mitre_d3fend": ["D3-ACH"],
    },

    "MO-NET-003": {
        # HTTP status interface disabled
        # 800-53: CM-7 → 800-171: 3.4.6, 3.4.7
        # CMMC L2
        "nist_800_171": ["3.4.6", "3.4.7"],
        "cmmc_level": 2,
        # T1190: Exploit Public-Facing Application — HTTP interface unauthenticated
        # T1133: External Remote Services — HTTP interface on port 28017
        "mitre_attack": ["T1190", "T1133"],
        # D3-ACH: Application Configuration Hardening — disable unnecessary services
        "mitre_d3fend": ["D3-ACH"],
    },

    "MO-NET-004": {
        # REST API disabled
        # 800-53: CM-7, AC-17 → 800-171: 3.4.6, 3.4.7
        # CMMC L2
        "nist_800_171": ["3.4.6", "3.4.7"],
        "cmmc_level": 2,
        # T1190: Exploit Public-Facing Application — REST API unauthenticated read
        "mitre_attack": ["T1190"],
        # D3-ACH: Application Configuration Hardening
        "mitre_d3fend": ["D3-ACH"],
    },

    "MO-NET-005": {
        # Wire compression review
        # 800-53: SC-8 → 800-171: 3.13.8
        # CMMC L2
        "nist_800_171": ["3.13.8"],
        "cmmc_level": 2,
        # T1040: Network Sniffing — compression+TLS can leak info via CRIME-style attacks
        "mitre_attack": ["T1040"],
        # D3-ET: Encrypted Tunnels
        "mitre_d3fend": ["D3-ET"],
    },

    # ------------------------------------------------------------------ #
    # Section 5 – Authorization (via authz_checks.py)
    # ------------------------------------------------------------------ #

    "MO-AUTHZ-001": {
        # Least privilege — root role restricted
        # 800-53: AC-6 → 800-171: 3.1.5, 3.1.6, AC-3 → 3.1.1, 3.1.2
        # CMMC L1: 3.1.1, 3.1.2, 3.1.5 are Level 1
        "nist_800_171": ["3.1.1", "3.1.2", "3.1.5"],
        "cmmc_level": 1,
        # T1078: Valid Accounts — root role = full DB access if compromised
        # T1068: Exploitation for Privilege Escalation — root role amplifies exploits
        "mitre_attack": ["T1078", "T1068"],
        # D3-RBAC: Role-Based Access Control
        # D3-UAP: User Account Permissions
        "mitre_d3fend": ["D3-RBAC", "D3-UAP"],
    },

    "MO-AUTHZ-002": {
        # Application accounts must not have root role
        # 800-53: AC-6(1) → 800-171: 3.1.5, 3.1.6
        # CMMC L1
        "nist_800_171": ["3.1.5", "3.1.6"],
        "cmmc_level": 1,
        # T1078: Valid Accounts — app account compromise with root = full DB takeover
        "mitre_attack": ["T1078"],
        # D3-RBAC: Role-Based Access Control
        "mitre_d3fend": ["D3-RBAC"],
    },

    "MO-AUTHZ-003": {
        # Custom roles follow least privilege
        # 800-53: AC-3, AC-6 → 800-171: 3.1.1, 3.1.2, 3.1.5
        # CMMC L1
        "nist_800_171": ["3.1.1", "3.1.2", "3.1.5"],
        "cmmc_level": 1,
        # T1078: Valid Accounts — overly broad custom roles amplify access
        "mitre_attack": ["T1078"],
        # D3-RBAC: Role-Based Access Control
        "mitre_d3fend": ["D3-RBAC"],
    },

    "MO-AUTHZ-004": {
        # userAdminAnyDatabase not for app accounts
        # 800-53: AC-5 → 800-171: 3.1.4 (separation of duties), AC-6 → 3.1.5
        # CMMC L2
        "nist_800_171": ["3.1.4", "3.1.5"],
        "cmmc_level": 2,
        # T1068: Exploitation for Privilege Escalation — userAdmin can create superusers
        # T1078: Valid Accounts — userAdmin enables full privilege escalation
        "mitre_attack": ["T1068", "T1078"],
        # D3-RBAC: Role-Based Access Control
        # D3-UAP: User Account Permissions
        "mitre_d3fend": ["D3-RBAC", "D3-UAP"],
    },

    # ------------------------------------------------------------------ #
    # Section 6 – Logging & Auditing (via logging_checks.py)
    # ------------------------------------------------------------------ #

    "MO-LOG-001": {
        # Audit logging enabled (Enterprise)
        # 800-53: AU-2, AU-12 → 800-171: 3.3.1, 3.3.2
        # CMMC L2
        "nist_800_171": ["3.3.1", "3.3.2"],
        "cmmc_level": 2,
        # T1562.001: Disable or Modify Tools — inadequate auditing enables evasion
        "mitre_attack": ["T1562.001"],
        # D3-ALCA: Application Log Audit
        "mitre_d3fend": ["D3-ALCA"],
    },

    "MO-LOG-002": {
        # systemLog destination configured
        # 800-53: AU-3, AU-9 → 800-171: 3.3.1
        # CMMC L2
        "nist_800_171": ["3.3.1"],
        "cmmc_level": 2,
        # T1562.001: Disable or Modify Tools — no log destination = no audit trail
        "mitre_attack": ["T1562.001"],
        # D3-ALCA: Application Log Audit
        "mitre_d3fend": ["D3-ALCA"],
    },

    "MO-LOG-003": {
        # Verbose logging for security events
        # 800-53: AU-12 → 800-171: 3.3.1, 3.3.2
        # CMMC L2
        "nist_800_171": ["3.3.1", "3.3.2"],
        "cmmc_level": 2,
        # T1562.001: Disable or Modify Tools — quiet mode suppresses security events
        "mitre_attack": ["T1562.001"],
        # D3-ALCA: Application Log Audit
        "mitre_d3fend": ["D3-ALCA"],
    },

    "MO-LOG-004": {
        # Log rotation configured
        # 800-53: AU-11, AU-9 → 800-171: 3.3.1
        # CMMC L2
        "nist_800_171": ["3.3.1"],
        "cmmc_level": 2,
        # T1562.001: Disable or Modify Tools — log exhaustion can disable audit
        "mitre_attack": ["T1562.001"],
        # D3-ALCA: Application Log Audit
        "mitre_d3fend": ["D3-ALCA"],
    },

    # ------------------------------------------------------------------ #
    # Section 7 – Container Runtime (via container_checks.py)
    # ------------------------------------------------------------------ #

    "MO-CONT-001": {
        # Non-root execution
        # 800-53: AC-6, CM-7 → 800-171: 3.1.5, 3.1.6, 3.4.6
        # CMMC L1: 3.1.5 is Level 1
        "nist_800_171": ["3.1.5", "3.1.6", "3.4.6"],
        "cmmc_level": 1,
        # T1611: Escape to Host — root in container enables escape via kernel vulns
        # T1068: Exploitation for Privilege Escalation — root UID amplifies exploit impact
        "mitre_attack": ["T1611", "T1068"],
        # D3-CH: Container Hardening
        # D3-UAP: User Account Permissions
        "mitre_d3fend": ["D3-CH", "D3-UAP"],
    },

    "MO-CONT-002": {
        # No privileged mode
        # 800-53: CM-6 → 800-171: 3.4.2
        # CMMC L2
        "nist_800_171": ["3.4.2", "3.4.6"],
        "cmmc_level": 2,
        # T1611: Escape to Host — privileged containers have full access to host
        "mitre_attack": ["T1611"],
        # D3-CH: Container Hardening
        "mitre_d3fend": ["D3-CH"],
    },

    "MO-CONT-003": {
        # No dangerous capabilities
        # 800-53: CM-6, CM-7 → 800-171: 3.4.6, 3.4.7
        # CMMC L2
        "nist_800_171": ["3.4.6", "3.4.7"],
        "cmmc_level": 2,
        # T1611: Escape to Host — excess capabilities enable container escape
        "mitre_attack": ["T1611"],
        # D3-CH: Container Hardening
        # D3-PH: Platform Hardening
        "mitre_d3fend": ["D3-CH", "D3-PH"],
    },

    "MO-CONT-004": {
        # Read-only root filesystem
        # 800-53: CM-6 → 800-171: 3.4.2
        # CMMC L2
        "nist_800_171": ["3.4.2"],
        "cmmc_level": 2,
        # T1611: Escape to Host — writable root FS enables persistence and escape
        # T1014: Rootkit — attacker installs rootkits / backdoors on writable FS
        "mitre_attack": ["T1611", "T1014"],
        # D3-CH: Container Hardening
        # D3-PH: Platform Hardening
        "mitre_d3fend": ["D3-CH", "D3-PH"],
    },

    "MO-CONT-005": {
        # Resource limits
        # 800-53: CM-6 → 800-171: 3.4.2
        # CMMC L2
        "nist_800_171": ["3.4.2"],
        "cmmc_level": 2,
        # T1499: Endpoint Denial of Service — unbounded resources enable DoS
        "mitre_attack": ["T1499"],
        # D3-CH: Container Hardening
        # D3-PH: Platform Hardening
        "mitre_d3fend": ["D3-CH", "D3-PH"],
    },

    "MO-CONT-006": {
        # No host namespace sharing
        # 800-53: CM-6, AC-6 → 800-171: 3.4.2, 3.1.3, 3.1.5
        # CMMC L2
        "nist_800_171": ["3.4.2", "3.1.3", "3.1.5"],
        "cmmc_level": 2,
        # T1611: Escape to Host — host namespace sharing grants extensive host visibility
        # T1049: System Network Connections Discovery — hostNetwork exposes host network
        "mitre_attack": ["T1611", "T1049"],
        # D3-CH: Container Hardening
        # D3-NI: Network Isolation
        "mitre_d3fend": ["D3-CH", "D3-NI"],
    },

    # ------------------------------------------------------------------ #
    # Section 8 – Version & Patching (via cve_scanner.py)
    # ------------------------------------------------------------------ #

    "MO-VER-001": {
        # MongoDB version CVE/KEV scan
        # 800-53: SI-2 (Flaw Remediation), RA-5 (Vulnerability Scanning)
        # 800-171: 3.14.1 (identify/correct flaws), 3.14.6 (monitor/scan)
        # CMMC L2
        "nist_800_171": ["3.14.1", "3.14.6"],
        "cmmc_level": 2,
        # T1190: Exploit Public-Facing Application — unpatched CVEs are exploitable
        # T1203: Exploitation for Client Execution — unpatched vulns enable RCE
        "mitre_attack": ["T1190", "T1203"],
        # D3-PH: Platform Hardening — patching reduces exploitable surface
        "mitre_d3fend": ["D3-PH"],
    },
}


def enrich(result) -> None:
    """
    Enrich a CheckResult in-place with NIST 800-171, CMMC, MITRE ATT&CK,
    and MITRE D3FEND data from the FRAMEWORK_MAP.

    Only sets values if the check_id is present in the map AND the field
    is currently empty (avoids overwriting manually-set values in check files).
    """
    data = FRAMEWORK_MAP.get(result.check_id)
    if not data:
        return
    if not result.nist_800_171:
        result.nist_800_171 = data.get("nist_800_171", [])
    if result.cmmc_level is None:
        result.cmmc_level = data.get("cmmc_level")
    if not result.mitre_attack:
        result.mitre_attack = data.get("mitre_attack", [])
    if not result.mitre_d3fend:
        result.mitre_d3fend = data.get("mitre_d3fend", [])


def enrich_all(results: list) -> list:
    """Enrich a list of CheckResult objects in-place; returns the same list."""
    for r in results:
        enrich(r)
    return results
