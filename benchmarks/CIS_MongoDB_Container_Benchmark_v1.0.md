# CIS MongoDB Container Security Benchmark v1.0

**Community Draft — March 2026**

> **Disclaimer:** This is a community-created benchmark, not an official CIS publication. It has not been reviewed, endorsed, or validated by the Center for Internet Security (CIS) or MongoDB Inc. The controls described herein are derived from publicly available security guidance including CIS Docker Benchmark v1.6, CIS Kubernetes Benchmark v1.8, NIST SP 800-190, and MongoDB security documentation. This document is provided for informational purposes only.

---

## Scope

This benchmark applies to MongoDB 6.0 and 7.0 running in container environments (Docker and Kubernetes). It covers:

- MongoDB configuration security (authentication, encryption, network)
- Authorization and access control
- Logging and audit configuration
- Container runtime hardening

For standalone VM deployments, the configuration controls (Sections 1-5) apply. Container-specific controls (Section 6) are not applicable to non-containerized deployments.

---

## Assessment Levels

- **Level 1** — Basic safeguarding. Applicable to all environments. Low operational impact.
- **Level 2** — Enhanced security for regulated environments (FedRAMP, CMMC, HIPAA). May require MongoDB Enterprise for some controls.

---

## Section 1: Authentication

### MO-AUTH-001: Authentication must be enabled
**Level 1**
**NIST 800-53:** IA-2, IA-5, AC-6

**Description:**
MongoDB must be started with the `--auth` flag or `security.authorization: enabled` in `mongod.conf` to require client authentication before allowing database access.

**Rationale:**
Without authentication, any network-reachable client can read, write, and delete all MongoDB data. This is incompatible with any regulated environment requirement.

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.security.authorization == "enabled"
// Check: "--noauth" not in argv
```

**Remediation:**
```yaml
# mongod.conf
security:
  authorization: enabled
```

**References:**
- https://www.mongodb.com/docs/manual/tutorial/enable-authentication/

---

### MO-AUTH-002: SCRAM-SHA-256 authentication mechanism required
**Level 2**
**NIST 800-53:** IA-5, SC-13

**Description:**
MongoDB user accounts must use SCRAM-SHA-256 as their authentication mechanism. SCRAM-SHA-1 uses the deprecated SHA-1 hash function and should not be used as the sole mechanism.

**Rationale:**
SCRAM-SHA-256 provides stronger cryptographic guarantees than SCRAM-SHA-1. For regulated environments, NIST SP 800-53 IA-5(1) requires the use of strong authentication mechanisms.

**Audit:**
```javascript
db.getUsers({showCredentials: true})
// Check: each user's credentials contains SCRAM-SHA-256 mechanism
```

**Remediation:**
```javascript
db.updateUser('username', {
  mechanisms: ['SCRAM-SHA-256'],
  pwd: passwordPrompt()
})
```

**References:**
- https://www.mongodb.com/docs/manual/core/security-scram/

---

### MO-AUTH-003: Replica set members must use keyFile or x.509 authentication
**Level 2**
**NIST 800-53:** IA-3, SC-8

**Description:**
In replica set deployments, all members must authenticate to each other using either a shared keyFile or x.509 certificates.

**Rationale:**
Without inter-member authentication, an unauthorized node could join the replica set and gain full access to all replicated data.

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.security.keyFile is set, OR
// Check: parsed.security.clusterAuthMode == "x509"
```

**Remediation:**
```bash
openssl rand -base64 756 > /etc/mongodb/keyfile
chmod 400 /etc/mongodb/keyfile
```
```yaml
# mongod.conf
security:
  keyFile: /etc/mongodb/keyfile
```

**References:**
- https://www.mongodb.com/docs/manual/core/security-internal-authentication/

---

### MO-AUTH-004: Administrative accounts must be secured with credentials
**Level 1**
**NIST 800-53:** IA-5, AC-2

**Description:**
At least one administrative user must be configured in the admin database with strong credentials before enabling authentication.

**Rationale:**
Enabling authentication without a pre-configured admin user locks out all access. Admin accounts without passwords are a critical security gap.

**Audit:**
```javascript
use admin
db.getUsers()
// Check: at least one user exists with root/userAdminAnyDatabase role
// Check: user has SCRAM credentials configured
```

**Remediation:**
```javascript
use admin
db.createUser({
  user: 'admin',
  pwd: passwordPrompt(),
  roles: [{role: 'userAdminAnyDatabase', db: 'admin'}]
})
```

---

### MO-AUTH-005: Role-based access control (RBAC) must be enabled
**Level 1**
**NIST 800-53:** AC-3, AC-6

**Description:**
MongoDB's RBAC system must be enabled via `security.authorization: enabled`. Without RBAC, authenticated users have unrestricted database access.

**Rationale:**
RBAC is the primary access control mechanism in MongoDB. Disabling it makes authentication moot from an authorization perspective.

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.security.authorization == "enabled"
```

---

## Section 2: Encryption

### MO-ENC-001: TLS must be required for all client connections
**Level 2**
**NIST 800-53:** SC-8, SC-13

**Description:**
MongoDB must be configured with `net.tls.mode: requireTLS` to enforce encrypted connections for all clients. Modes `allowTLS` and `preferTLS` permit unencrypted connections.

**Rationale:**
Without TLS, MongoDB traffic including credentials and data is transmitted in plaintext and vulnerable to interception.

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.net.tls.mode == "requireTLS"
```

**Remediation:**
```yaml
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/server.pem
    CAFile: /etc/mongodb/ca.pem
```

---

### MO-ENC-002: TLS must be used for replica set inter-member communication
**Level 2**
**NIST 800-53:** SC-8, SC-13

**Description:**
Replica set inter-member communication must be encrypted. This is achieved either by requiring TLS globally (`net.tls.mode: requireTLS`) or by using x.509 cluster authentication.

**Remediation:**
Enable TLS globally (covers replication) or configure x.509 cluster auth: `security.clusterAuthMode: x509`

---

### MO-ENC-003: TLS must use strong cipher suites (TLS 1.2+ minimum)
**Level 2**
**NIST 800-53:** SC-13

**Description:**
TLS 1.0 and 1.1 must be disabled. Certificate and hostname validation must not be disabled.

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.net.tls.disabledProtocols includes "TLS1_0,TLS1_1"
// Check: parsed.net.tls.allowInvalidCertificates == false
// Check: parsed.net.tls.allowInvalidHostnames == false
```

**Remediation:**
```yaml
net:
  tls:
    disabledProtocols: TLS1_0,TLS1_1
    allowInvalidCertificates: false
    allowInvalidHostnames: false
```

---

### MO-ENC-004: TLS CA certificate file must be configured
**Level 2**
**NIST 800-53:** SC-8, IA-3

**Description:**
When TLS is enabled, a CA certificate file must be configured to validate client and peer certificates.

**Remediation:**
```yaml
net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/server.pem
    CAFile: /etc/mongodb/ca.pem
```

---

### MO-ENC-005: Encryption at rest must be enabled
**Level 2**
**NIST 800-53:** SC-28

**Description:**
Data at rest must be encrypted. MongoDB Enterprise supports native encryption at rest. Community Edition should use filesystem-level encryption (LUKS, dm-crypt).

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.security.enableEncryption == true (Enterprise)
// OR verify filesystem encryption via OS configuration
```

**Remediation (Enterprise):**
```yaml
security:
  enableEncryption: true
  encryptionKeyFile: /etc/mongodb/encryption.key
```

---

## Section 3: Network Security

### MO-NET-001: MongoDB must not bind to all network interfaces
**Level 1**
**NIST 800-53:** SC-7

**Description:**
`net.bindIp` must be restricted to specific trusted interfaces. Setting `net.bindIpAll: true` or binding to `0.0.0.0` exposes MongoDB on all interfaces.

**Audit:**
```javascript
db.adminCommand({getCmdLineOpts: 1})
// Check: parsed.net.bindIp does not contain "0.0.0.0", "::", or "*"
// Check: parsed.net.bindIpAll != true
```

**Remediation:**
```yaml
net:
  bindIp: 127.0.0.1,10.0.1.10
```

---

### MO-NET-002: MongoDB should not use the default port 27017
**Level 2**
**NIST 800-53:** CM-7

**Description:**
Consider changing the default MongoDB port (27017) to reduce automated scanner exposure. This is a defense-in-depth measure, not a primary security control.

---

### MO-NET-003: MongoDB HTTP status interface must be disabled
**Level 1**
**NIST 800-53:** CM-7

**Description:**
The MongoDB HTTP status interface (deprecated in 3.2, removed in 3.6) must not be enabled. For MongoDB 3.6+, this interface does not exist and this check passes automatically.

**Remediation (MongoDB < 3.6):**
```yaml
net:
  http:
    enabled: false
```

---

### MO-NET-004: MongoDB REST API interface must be disabled
**Level 1**
**NIST 800-53:** CM-7, AC-17

**Description:**
The MongoDB REST interface (`net.http.RESTInterfaceEnabled`) provided unauthenticated read access and must be disabled.

**Remediation (MongoDB < 3.6):**
```yaml
net:
  http:
    RESTInterfaceEnabled: false
```

---

### MO-NET-005: Wire protocol compression should be reviewed
**Level 2**
**NIST 800-53:** SC-8

**Description:**
MongoDB wire protocol compression (snappy, zlib, zstd) can be used to reduce bandwidth but may introduce CRIME-style vulnerabilities when combined with TLS encryption. Review compression in context of data sensitivity.

---

## Section 4: Authorization

### MO-AUTHZ-001: Least privilege — root role restricted to administrators
**Level 1**
**NIST 800-53:** AC-6

**Description:**
The MongoDB root role grants unrestricted access to all resources. Only designated system administrators should be assigned this role.

**Audit:**
```javascript
db.getUsers({showCredentials: true})
// Review users with {role: "root", db: "admin"}
```

---

### MO-AUTHZ-002: Application service accounts must not have root role
**Level 1**
**NIST 800-53:** AC-6(1)

**Description:**
Application service accounts should have only the roles required for their function — typically `readWrite` on specific databases. They must not be assigned root or any-database roles.

**Remediation:**
```javascript
// Create application account with minimal roles
db.createUser({
  user: 'app',
  pwd: passwordPrompt(),
  roles: [{role: 'readWrite', db: 'appdb'}]
})
```

---

### MO-AUTHZ-003: Custom roles must follow the principle of least privilege
**Level 2**
**NIST 800-53:** AC-6

**Description:**
Custom MongoDB roles must be scoped to the minimum privileges required. Roles inheriting from root or using anyResource should be reviewed and removed.

**Audit:**
```javascript
db.getRoles({showBuiltinRoles: false})
// Review inheritedRoles for superuser roles
// Review privileges for anyResource: true
```

---

### MO-AUTHZ-004: userAdminAnyDatabase must not be assigned to application accounts
**Level 2**
**NIST 800-53:** AC-5, AC-6

**Description:**
The `userAdminAnyDatabase` role allows privilege escalation to any database. It must be restricted to dedicated human administrator accounts in the admin database.

---

## Section 5: Logging and Auditing

### MO-LOG-001: MongoDB audit logging must be enabled
**Level 2**
**NIST 800-53:** AU-2, AU-12

**Description:**
MongoDB Enterprise's audit logging must be configured to capture authentication events, administrative operations, and data access patterns.

**Note:** Native audit logging requires MongoDB Enterprise. Community Edition deployments should implement application-layer audit logging or use MongoDB Atlas.

**Remediation (Enterprise):**
```yaml
security:
  auditLog:
    destination: file
    format: JSON
    path: /var/log/mongodb/audit.json
```

---

### MO-LOG-002: systemLog destination must be explicitly configured
**Level 2**
**NIST 800-53:** AU-3

**Description:**
MongoDB's systemLog must be directed to a persistent file or syslog destination with log append mode enabled. Quiet mode must be disabled.

**Remediation:**
```yaml
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
  logAppend: true
  quiet: false
```

---

### MO-LOG-003: Log verbosity must be sufficient for security event detection
**Level 2**
**NIST 800-53:** AU-12

**Description:**
MongoDB log verbosity must capture authentication failures and access control events. Quiet mode must not be enabled.

**Remediation:**
```yaml
systemLog:
  quiet: false
  verbosity: 0
  component:
    accessControl:
      verbosity: 1
    command:
      verbosity: 1
```

---

### MO-LOG-004: Log rotation must be configured
**Level 2**
**NIST 800-53:** AU-11

**Description:**
MongoDB log files must be rotated to prevent disk exhaustion. This can be configured natively or via external tools like logrotate.

**Remediation:**
```yaml
systemLog:
  logRotate: reopen
```

---

## Section 6: Container Runtime Hardening

### MO-CONT-001: MongoDB must run as a non-root user
**Level 1**
**NIST 800-53:** AC-6, CM-7

**Description:**
The MongoDB container must run as a non-root user (UID != 0). The official MongoDB Docker image uses UID 999 (mongodb user).

**Audit:**
```bash
docker inspect <container> --format '{{.Config.User}}'
# or for Kubernetes:
kubectl get pod <pod> -o json | jq '.spec.containers[].securityContext.runAsUser'
```

**Remediation:**
```yaml
# Kubernetes
securityContext:
  runAsUser: 999
  runAsNonRoot: true
```

---

### MO-CONT-002: MongoDB container must not run in privileged mode
**Level 1**
**NIST 800-53:** CM-7, AC-6

**Description:**
The MongoDB container must not be run with `--privileged` flag or `privileged: true` in the pod spec.

**Remediation:**
```yaml
securityContext:
  privileged: false
  allowPrivilegeEscalation: false
```

---

### MO-CONT-003: Dangerous Linux capabilities must not be granted
**Level 2**
**NIST 800-53:** CM-7, AC-6

**Description:**
MongoDB does not require elevated Linux capabilities. The container should drop ALL capabilities and add none.

**Remediation:**
```yaml
securityContext:
  capabilities:
    drop: [ALL]
    add: []
```

---

### MO-CONT-004: Container root filesystem should be read-only
**Level 2**
**NIST 800-53:** CM-7, SC-28

**Description:**
A read-only root filesystem prevents runtime modification of MongoDB binaries and configuration. MongoDB data should be stored on a dedicated writable volume.

**Remediation:**
```yaml
securityContext:
  readOnlyRootFilesystem: true
volumes:
- name: mongo-data
  persistentVolumeClaim:
    claimName: mongo-pvc
```

---

### MO-CONT-005: Container must have memory and CPU resource limits
**Level 2**
**NIST 800-53:** SC-6

**Description:**
Resource limits prevent a MongoDB container from consuming unbounded host CPU or memory, which could cause denial-of-service.

**Remediation:**
```yaml
resources:
  limits:
    memory: "2Gi"
    cpu: "2"
  requests:
    memory: "512Mi"
    cpu: "500m"
```

---

### MO-CONT-006: Container must not share host namespaces
**Level 1**
**NIST 800-53:** SC-4, SC-7, AC-6

**Description:**
The MongoDB container must not share host network, PID, or IPC namespaces.

**Audit:**
```bash
kubectl get pod <pod> -o json | jq '.spec | {hostNetwork, hostPID, hostIPC}'
```

**Remediation:**
Remove `hostNetwork: true`, `hostPID: true`, and `hostIPC: true` from the pod spec.

---

## Section 7: Version and Patching

### MO-VER-001: MongoDB version must not have known critical CVEs
**Level 1**
**NIST 800-53:** SI-2, RA-5

**Description:**
The MongoDB version must be checked against the NIST National Vulnerability Database (NVD) and CISA Known Exploited Vulnerabilities (KEV) catalog for known vulnerabilities.

**Audit:**
```javascript
db.version()
// Cross-reference with NVD: https://nvd.nist.gov/
// Cross-reference with CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
```

**Remediation:**
Upgrade to the latest patched MongoDB release. Prioritize upgrades for versions with CISA KEV entries.

**References:**
- https://www.mongodb.com/docs/manual/release-notes/
- https://nvd.nist.gov/
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog

### MO-VER-002: MongoDB version must be within supported lifecycle
**Level 1**
**NIST 800-53:** SI-2

**Description:**
MongoDB versions that have reached End of Life (EOL) no longer receive security patches and must be upgraded.

**Current support status:**
- MongoDB 8.0: Active — Long Term Support
- MongoDB 7.0: Active — Long Term Support
- MongoDB 6.0: Active — Long Term Support
- MongoDB 5.0: EOL
- MongoDB 4.4 and earlier: EOL

**References:**
- https://www.mongodb.com/support-policy/lifecycles

---

## Appendix A: Control Cross-Reference

| Control ID    | NIST 800-53     | NIST 800-171    | CMMC Level | CIS Benchmark |
|---------------|-----------------|-----------------|------------|---------------|
| MO-AUTH-001   | IA-2, IA-5      | 3.5.1, 3.5.2    | L1         | Draft 2.1     |
| MO-AUTH-002   | IA-5, SC-13     | 3.5.3, 3.5.10   | L2         | Draft 2.2     |
| MO-AUTH-003   | IA-3, SC-8      | 3.5.2, 3.13.8   | L2         | Draft 2.3     |
| MO-AUTH-004   | IA-5, AC-2      | 3.5.1, 3.5.2    | L1         | Draft 2.4     |
| MO-AUTH-005   | AC-3, AC-6      | 3.1.1, 3.1.5    | L1         | Draft 2.5     |
| MO-ENC-001    | SC-8, SC-13     | 3.13.8          | L2         | Draft 3.1     |
| MO-ENC-002    | SC-8            | 3.13.8          | L2         | Draft 3.2     |
| MO-ENC-003    | SC-13           | 3.13.10         | L2         | Draft 3.3     |
| MO-ENC-004    | SC-8, IA-3      | 3.13.8, 3.5.2   | L2         | Draft 3.4     |
| MO-ENC-005    | SC-28           | 3.13.16         | L2         | Draft 3.5     |
| MO-NET-001    | SC-7            | 3.13.1, 3.13.5  | L1         | Draft 4.1     |
| MO-NET-002    | CM-7            | 3.4.6           | L2         | Draft 4.2     |
| MO-NET-003    | CM-7            | 3.4.6, 3.4.7    | L2         | Draft 4.3     |
| MO-NET-004    | CM-7, AC-17     | 3.4.6, 3.4.7    | L2         | Draft 4.4     |
| MO-NET-005    | SC-8            | 3.13.8          | L2         | Draft 4.5     |
| MO-AUTHZ-001  | AC-6            | 3.1.1, 3.1.5    | L1         | Draft 5.1     |
| MO-AUTHZ-002  | AC-6(1)         | 3.1.5, 3.1.6    | L1         | Draft 5.2     |
| MO-AUTHZ-003  | AC-6            | 3.1.1, 3.1.5    | L1         | Draft 5.3     |
| MO-AUTHZ-004  | AC-5, AC-6      | 3.1.4, 3.1.5    | L2         | Draft 5.4     |
| MO-LOG-001    | AU-2, AU-12     | 3.3.1, 3.3.2    | L2         | Draft 6.1     |
| MO-LOG-002    | AU-3, AU-9      | 3.3.1           | L2         | Draft 6.2     |
| MO-LOG-003    | AU-12           | 3.3.1, 3.3.2    | L2         | Draft 6.3     |
| MO-LOG-004    | AU-11           | 3.3.1           | L2         | Draft 6.4     |
| MO-CONT-001   | AC-6, CM-7      | 3.1.5, 3.4.6    | L1         | Draft 7.1     |
| MO-CONT-002   | CM-7, AC-6      | 3.4.2, 3.4.6    | L2         | Draft 7.2     |
| MO-CONT-003   | CM-7            | 3.4.6, 3.4.7    | L2         | Draft 7.3     |
| MO-CONT-004   | CM-7, SC-28     | 3.4.2           | L2         | Draft 7.4     |
| MO-CONT-005   | SC-6            | 3.4.2           | L2         | Draft 7.5     |
| MO-CONT-006   | SC-4, SC-7      | 3.4.2, 3.1.5    | L2         | Draft 7.6     |
| MO-VER-001    | SI-2, RA-5      | 3.14.1, 3.14.6  | L2         | Draft 8.1     |
| MO-VER-002    | SI-2            | 3.14.1          | L1         | Draft 8.2     |
