# Korrith Validation Catalog

This is the catalog of everything Argus checks across the estate. It is the definition of "the necessary steps." It is organized by domain so coverage is complete rather than scattered, aligned to the standards auditors use (OWASP Top 10, CIS Benchmarks, and the relevant compliance frameworks), and it is a living document that grows as technology and threats advance.

Every check runs the same loop: find, prove, fix, verify. Argus detects the weakness, proves it is real on an asset you own or are authorized to manage, drafts the fix, and on your approval applies it and re-tests to confirm it holds. Disruptive checks are non-destructive by default and scheduled so the test never becomes the outage. Argus surfaces everything and hides nothing.

## 1. Identity and access

- Multi-factor authentication enforced on every admin and user surface.
- Brute-force protection: rate limiting, lockout, and captcha on login and any auth endpoint.
- Password policy strength and breached-password detection.
- Session security: secure and httponly cookies, session timeout, protection against fixation and hijacking.
- SSH key hygiene, key rotation, and removal of stale keys.
- Default, weak, or shared credentials anywhere on the estate.
- Account enumeration and excessive privilege.

## 2. Exposure and reachable files

- Directory listing enabled where it should not be.
- Exposed sensitive files: .env, .git, configuration, backups, database dumps, logs.
- Open admin panels, debug endpoints, and developer tools facing the internet.
- Services and ports that should never be public (databases, caches, internal APIs).
- Error pages and responses that leak stack traces, versions, or internal paths.
- Public cloud storage or buckets left readable.

## 3. Secrets and credentials

- Hardcoded secrets, API keys, and passwords in code and configuration.
- Secrets buried in git history even after removal from the current code.
- Secrets surfacing publicly on code hosts, paste sites, or the dark web.
- Weak, expired, or never-rotated keys and certificates.
- Missing centralized secret management and rotation.

## 4. Web application

- The OWASP Top 10: injection, broken access control, cryptographic failures, insecure design, security misconfiguration, vulnerable components, authentication failures, data integrity failures, logging gaps, and server-side request forgery.
- Cross-site scripting and cross-site request forgery.
- Insecure direct object references and authorization bypass.
- Missing or weak security headers.
- TLS and SSL grade, certificate validity, and expiry.
- Outdated or vulnerable framework and library versions.

## 5. Server and host hardening

- OS and package patch level against known CVEs.
- Unnecessary running services and open ports.
- Firewall posture at the edge and on the host.
- File integrity monitoring and configuration drift.
- Least privilege, sudo configuration, and root access controls.
- Intrusion prevention (fail2ban or equivalent) and malware scanning.
- Kernel and system hardening against CIS benchmarks.

## 6. Data protection and privacy

- Encryption in transit and at rest.
- PII discovery and handling, with exposure detection.
- Backup integrity, immutability, and ransomware resilience.
- Data retention and deletion against policy.

## 7. Supply chain and dependencies

- A software bill of materials for every application.
- Continuous CVE watch across all dependencies, correlated across the fleet.
- Image and package provenance and signature verification.
- Tamper detection in the build and deploy pipeline.

## 8. Cryptography and quantum readiness

- Inventory of every algorithm, key, and certificate across the estate.
- Flagging of quantum-vulnerable cryptography.
- Hybrid post-quantum TLS at the edge.
- A per-client migration roadmap and a readiness certification.

## 9. Resilience and recovery

- Tested restores that prove recovery actually works, not just that a backup exists.
- Disaster recovery readiness scoring and rehearsed failover.
- Synthetic uptime and response checks on every site.
- Infrastructure as code so a lost server is a rebuild, not a crisis.

## 10. Compliance and process

- Continuous mapping to SOC 2, ISO 27001, PCI DSS, HIPAA, and GDPR.
- Automatically generated, audit-ready evidence.
- Policy and process gaps, not just technical ones.

## A living catalog

This list is a starting standard, not a ceiling. New attack classes appear constantly, from new CVEs to AI-driven attacks to quantum threats. Each new check becomes a new test on the spine that plugs into the same loop, so the catalog expands without re-architecting anything. And because every client rides the same event layer, the moment a novel attack or weakness is seen on one client, the check that catches it protects every other client immediately. The catalog gets stronger with every client added and every threat encountered. That is what keeps Argus ten steps ahead instead of one step behind.
