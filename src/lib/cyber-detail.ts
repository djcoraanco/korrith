import type { Insight, Initiative } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { findingType, type FindingType } from "@/lib/cyber";
import { crowdsecState, type CrowdsecBreakdown } from "@/lib/agents/crowdsec";

/*
 * Backing data for the finding detail view (the audit skeleton): provenance,
 * the raw evidence from the real scan, why it matters, remediation with control
 * references, and the honest verification state. Profile agnostic: a finding is a
 * finding whether reached from the client priority queue or the estate roll-up.
 * No fabrication: evidence is the actual posture-scan payload, and where a record
 * was not measured the field is simply absent.
 */

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}

export type FindingDetail = {
  insight: Insight;
  // The most-advanced initiative raised from this finding, if any.
  initiative: Initiative | null;
  // The site this finding concerns (when it is site-scoped) and its host.
  site: { id: string; name: string; host: string | null; clientName: string | null } | null;
  // The raw evidence blocks from the latest posture scan of that site.
  evidence: { headers: Json | null; tls: Json | null; email: Json | null; dns: Json | null; attack: Json | null; scannedAt: Date | null } | null;
  // The captured IP for the affected asset, if a scan recorded one.
  assetIp: string | null;
  // Prior occurrences of this finding across scans of the asset.
  history: { firstSeen: Date; scans: number; priorResolved: number };
  // The crowdsec origin/scenario breakdown, for a crowdsec finding's evidence (what was
  // observed: community intel versus on-host detections). null for any other finding.
  crowdsec: CrowdsecBreakdown | null;
  type: FindingType;
};

// Load one finding and everything the detail view renders, org-scoped.
export async function loadFindingDetail(orgId: string, id: string): Promise<FindingDetail | null> {
  const insight = await prisma.insight.findFirst({ where: { id, orgId } });
  if (!insight) return null;

  const initiative = await prisma.initiative.findFirst({
    where: { orgId, insightId: insight.id },
    orderBy: { createdAt: "desc" },
  });

  let site: FindingDetail["site"] = null;
  let evidence: FindingDetail["evidence"] = null;
  let assetIp: string | null = null;
  // History: when this finding was first raised for the asset, how many scans of
  // the asset are on record, and how many of this finding's prior versions were
  // resolved. Real counts; "first occurrence" reads honestly when there are none.
  let history: FindingDetail["history"] = { firstSeen: insight.createdAt, scans: 0, priorResolved: 0 };

  if (insight.entityType === "site") {
    const s = await prisma.site.findFirst({
      where: { id: insight.entityId, orgId },
      include: { domain: true, client: true },
    });
    if (s) {
      site = { id: s.id, name: s.name, host: s.domain?.name ?? null, clientName: s.client?.name ?? null };
      const [ev, scans, priorResolved, earliest] = await Promise.all([
        prisma.event.findFirst({
          where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: s.id },
          orderBy: { createdAt: "desc" },
        }),
        prisma.event.count({ where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: s.id } }),
        prisma.insight.count({ where: { orgId, entityType: "site", entityId: s.id, status: "resolved", title: insight.title, id: { not: insight.id } } }),
        prisma.insight.findFirst({ where: { orgId, entityType: "site", entityId: s.id, title: insight.title }, orderBy: { createdAt: "asc" }, select: { createdAt: true } }),
      ]);
      if (ev) {
        const p = obj(ev.payload);
        assetIp = p && typeof p.ip === "string" ? p.ip : null;
        evidence = {
          headers: p ? obj(p.headers) : null,
          tls: p ? obj(p.tls) : null,
          email: p ? obj(p.email) : null,
          dns: p ? obj(p.dns) : null,
          attack: p ? obj(p.attack) : null,
          scannedAt: ev.createdAt,
        };
      }
      history = { firstSeen: earliest?.createdAt ?? insight.createdAt, scans, priorResolved };
    }
  }

  // A crowdsec finding carries the origin/scenario breakdown as its evidence (what was
  // observed), kept distinct from the remediation. Estate-only by construction.
  const crowdsec = insight.sourceAgent === "crowdsec" ? (await crowdsecState(orgId))?.breakdown ?? null : null;

  return { insight, initiative, site, evidence, assetIp, history, crowdsec, type: findingType(insight) };
}

// Plain-language impact per finding type.
export const WHY: Record<FindingType, string> = {
  headers:
    "Missing OWASP secure response headers leave the site open to clickjacking, MIME sniffing, mixed-content and cross-site scripting that browsers would otherwise block. They are a cheap, high-leverage first line of defence.",
  tls: "Weak or untrusted TLS lets an attacker on the path read or tamper with traffic and undermines every other control that assumes the channel is private.",
  cert: "An expiring or invalid certificate breaks trust for every visitor (browser warnings, blocked API calls) and, once expired, takes the site offline.",
  dmarc:
    "Without SPF, DKIM and an enforcing DMARC policy, anyone can send mail that appears to come from this domain, enabling phishing of staff, customers and partners.",
  dnssec:
    "Without DNSSEC, DNS answers can be spoofed to redirect users to attacker infrastructure; without CAA, any CA can be tricked into issuing a certificate for the domain.",
  host: "If the host serving the site is not linked, its real posture (firewall, malware, backups) cannot be verified, leaving a blind spot for the part of the stack most exposed to compromise.",
  secret: "A secret committed to source or config can be read by anyone with access to the tree and is trivially extracted from history, granting an attacker the access the credential protects until it is rotated.",
  intrusion: "CrowdSec blocking source IPs shows the perimeter is actively probed and that detection and response are working; the blocked scenarios indicate what attackers are attempting, informing hardening priorities. It is evidence of attempts, not a confirmed compromise.",
  backup: "A backup that cannot be restored, or that is stale or missing, means a recovery is not actually possible: an incident (ransomware, data loss, hardware failure) would not be survivable. Verifying recovery by a real restore into a scratch database is the only proof a backup works.",
  config: "Insecure default configuration of the host, container or OS is exactly what attackers look for first: an exposed service, an over-permissive file mode, a disabled hardening flag. Each misconfiguration is a concrete, low-cost fix that closes a known weakness before it is exploited, and maps directly to a CIS Benchmark recommendation.",
  other: "This finding affects the security posture of the asset it concerns; review the evidence and remediate.",
};

// Severity reasoning, plain language.
export function severityReason(sev: Insight["severity"]): string {
  switch (sev) {
    case "critical":
      return "Critical: directly exploitable with severe impact; address immediately.";
    case "high":
      return "High: a real, exploitable weakness; schedule promptly.";
    case "medium":
      return "Medium: weakens defence-in-depth; fix in the normal cycle.";
    case "low":
      return "Low: hardening or hygiene; worth doing, not urgent.";
    default:
      return "Informational: context, not an exposure.";
  }
}

export type Reference = { label: string; control: string };

// Control references per finding type (OWASP / CIS / NIST 800-53). These are the
// real control IDs that govern each area, shown next to the concrete fix.
export const REFERENCES: Record<FindingType, Reference[]> = {
  headers: [
    { label: "OWASP", control: "Secure Headers Project (HSTS, CSP, X-Frame-Options)" },
    { label: "OWASP ASVS", control: "V14.4 HTTP Security Headers" },
    { label: "NIST 800-53", control: "SC-8 Transmission Confidentiality & Integrity" },
  ],
  tls: [
    { label: "OWASP", control: "Transport Layer Protection Cheat Sheet" },
    { label: "CIS", control: "Benchmark: TLS 1.2/1.3 only, disable legacy" },
    { label: "NIST 800-52r2", control: "TLS Server configuration guidelines" },
  ],
  cert: [
    { label: "CIS", control: "Control 3.10 Encrypt data in transit" },
    { label: "NIST 800-53", control: "SC-12 Cryptographic Key Establishment" },
  ],
  dmarc: [
    { label: "NIST 800-177", control: "Trustworthy Email (SPF, DKIM, DMARC)" },
    { label: "CIS", control: "Control 9.2 Email anti-spoofing (DMARC reject)" },
    { label: "M3AAWG", control: "DMARC deployment best practices" },
  ],
  dnssec: [
    { label: "NIST 800-81-2", control: "Secure DNS Deployment (DNSSEC)" },
    { label: "CAB Forum", control: "CAA record enforcement" },
    { label: "CIS", control: "Control 4 Secure Configuration" },
  ],
  host: [
    { label: "CIS", control: "Control 4 Secure Configuration of Assets" },
    { label: "NIST 800-53", control: "CM-8 System Component Inventory" },
  ],
  secret: [
    { label: "OWASP", control: "A02:2021 Cryptographic Failures (exposed secrets)" },
    { label: "OWASP", control: "A05:2021 Security Misconfiguration" },
    { label: "CIS", control: "Control 3 Data Protection / Control 16 Application Software Security" },
    { label: "NIST 800-53", control: "IA-5 Authenticator Management / AC-3 Access Enforcement" },
  ],
  intrusion: [
    { label: "CIS", control: "Control 8 Audit Log Management / Control 13 Network Monitoring & Defense" },
    { label: "NIST 800-53", control: "SI-4 System Monitoring / IR-4 Incident Handling / AU-6 Audit Review" },
    { label: "ISO 27001", control: "A.8.16 Monitoring activities / A.5.25 Response to incidents" },
  ],
  backup: [
    { label: "CIS", control: "Control 11 Data Recovery" },
    { label: "NIST 800-53", control: "CP-9 System Backup / CP-10 System Recovery & Reconstitution" },
    { label: "ISO 27001", control: "A.8.13 Information backup / A.17 Business continuity" },
  ],
  config: [
    { label: "CIS", control: "Benchmarks (Docker / Linux) and Control 4 Secure Configuration" },
    { label: "NIST 800-53", control: "CM-6 Configuration Settings / CM-7 Least Functionality" },
    { label: "ISO 27001", control: "A.8.9 Configuration management" },
  ],
  other: [{ label: "NIST CSF", control: "Identify / Protect" }],
};

// A CVSS-style base vector per finding type, where one applies. This is a curated
// severity assessment (like the remediation advice), not a scanned value, and is
// labelled as such in the view. Null where a CVSS framing does not fit.
export const CVSS: Record<FindingType, { vector: string; band: string } | null> = {
  headers: { vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", band: "low: assists XSS/clickjacking" },
  tls: { vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", band: "high: on-path interception" },
  cert: { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", band: "availability/trust on expiry" },
  dmarc: { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:H/A:N", band: "medium: domain spoofing" },
  dnssec: { vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N", band: "high: DNS spoofing / mis-issuance" },
  host: null,
  secret: { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", band: "high: credential exposure" },
  intrusion: null,
  backup: null,
  config: null,
  other: null,
};

// Whether the curated CVSS-style impact band disagrees with the assigned finding
// severity (severity is business priority; the CVSS-style line is technical impact
// class). When true the surfaces add a one-line clarifier so a "Severity Low" next
// to a "high" impact band never reads as a contradiction.
export function cvssSeverityMismatch(band: string | undefined | null, severity: Insight["severity"]): boolean {
  if (!band) return false;
  const m = band.toLowerCase().match(/^(low|medium|high|critical)\b/);
  if (!m) return false;
  const bandLevel = m[1] === "critical" ? "high" : m[1];
  const sevLevel = severity === "critical" || severity === "high" ? "high" : severity === "medium" ? "medium" : "low";
  return bandLevel !== sevLevel;
}

// One line on how each check was performed (what was queried/observed), so the
// detail reads as a real assessment. {host} is substituted with the asset.
export const METHODOLOGY: Record<FindingType, string> = {
  headers: "Sent GET https://{host}/ and read the response headers against the OWASP Secure Headers set.",
  tls: "Opened a TLS handshake to {host}:443 and read the negotiated protocol and certificate-chain validation.",
  cert: "Read the certificate validity window from the live TLS connection (cert-watch owns expiry).",
  dmarc: "Queried TXT at {host} and _dmarc.{host}, plus common DKIM selectors, over DNS-over-HTTPS.",
  dnssec: "Queried DS, CAA and CNAME records for {host} over DNS-over-HTTPS, and read the resolver AD flag.",
  host: "Compared the site's resolved IP and assigned host asset against the estate VPS.",
  secret: "Scanned the estate's own source and config tree with gitleaks (files only, redacted); only a masked excerpt is retained.",
  intrusion: "Read the estate's own CrowdSec read-only (LAPI or cscli): active decisions and the last 24h of alerts, summarised. Attacker source IPs only; no internal host data.",
  backup: "Fetched the latest off-box DB backup from B2 (read-only), restored it into an isolated disposable scratch database, ran integrity checks, then dropped the scratch. Only result and integrity metrics are kept; never backup contents.",
  config: "Scanned the estate's own configuration (Dockerfile, container and OS config) with Trivy misconfiguration policies and mapped each failing check to its CIS Benchmark recommendation.",
  // The generic bucket is never rendered as the methodology directly: findingMethodology
  // routes an "other"-type finding to its real source engine instead. Kept neutral (not
  // "site-posture") so the string can never misattribute a non-site-posture finding.
  other: "Observed during the platform assessment.",
};

// The real source engine a finding came from, keyed by its source agent. Findings
// routed to the generic "other" finding type (vuln-scan and sast both map to "other")
// must report THIS, never the site-posture default. Sources whose finding TYPE already
// carries a correct, specific methodology (site-posture Layer 1 checks, secret-scan,
// crowdsec, cert-watch, backup-verify, config-posture) are not listed here and keep
// their existing type-based methodology unchanged.
const SOURCE_METHODOLOGY: Record<string, string> = {
  "sast": "Static analysis of the estate's own source code with Semgrep and a vendored offline security ruleset.",
  "vuln-scan": "Dependency scan of the estate's own software with Trivy and npm audit against the advisory databases.",
  "sbom": "Inventoried the estate's own components with Trivy in CycloneDX format and cross-referenced the known CVEs.",
  "crypto-probe": "Read the negotiated TLS transport (protocol, key exchange and certificate key) from the live handshake.",
  "identity-access": "Read the target's own auth store at role and count level (privileged inventory, MFA posture, new-admin diff against the stored baseline, file-integrity indicator), with no end-user PII.",
  "crypto-inventory": "Consolidated the cryptographic inventory from the recorded TLS transport (versions, ciphers, certificate keys and signatures) and the host-internal primitives, and flagged classical pre-quantum primitives.",
  "os-patch": "Scanned the deployed container image's OS package layer with Trivy and reported which OS packages have a published security update available (patch posture, not the CVEs).",
  "host-malware": "Read the read-only ClamAV scan evidence written on the host (engine, signature date, scan recency, file count and infected entries), surfacing only redacted identifiers (basename and sha256), never file contents or full paths.",
  "cms-scan": "Fingerprinted the CMS outside-in from the public homepage (WordPress generator meta and asset traces), read the core version, and enumerated the plugins and themes that leave public traces, then compared versions against WordPress.org and known vulnerabilities against the configured vuln database. Outside-in and partial, never a complete inventory.",
  "argus-core": "Argus platform reasoning over the assembled real signals.",
};

// The methodology line for a finding, derived from its REAL source engine, never a
// hardcoded site-posture default. A finding whose finding TYPE carries a specific,
// correct methodology (the site-posture Layer 1 checks, secret-scan, crowdsec,
// cert-watch, backup-verify, config-posture) keeps it; a finding in the generic "other"
// bucket (vuln-scan, sast, argus) reports its source engine; anything else falls back
// to "Observed during the <real source> scan", never site-posture.
export function findingMethodology(insight: { sourceAgent: string; title: string }, host: string | null | undefined): string {
  const h = host ?? "the host";
  const type = findingType(insight);
  if (type !== "other") return METHODOLOGY[type].replace(/\{host\}/g, h);
  return SOURCE_METHODOLOGY[insight.sourceAgent] ?? `Observed during the ${insight.sourceAgent} scan.`;
}

// Control mapping per finding type across the frameworks (preview of phase 3).
export const CONTROL_MAP: Record<FindingType, { fw: string; ctrl: string }[]> = {
  headers: [
    { fw: "OWASP", ctrl: "ASVS V14.4 - HTTP security headers" },
    { fw: "CIS", ctrl: "16.11 - secure web application configuration" },
    { fw: "NIST 800-53", ctrl: "SC-8 - transmission confidentiality & integrity" },
    { fw: "ISO 27001", ctrl: "A.8.26 - application security requirements" },
    { fw: "SOC 2", ctrl: "CC6.6 - protect against external threats" },
  ],
  tls: [
    { fw: "OWASP", ctrl: "Transport Layer Protection Cheat Sheet" },
    { fw: "CIS", ctrl: "3.10 - encrypt sensitive data in transit" },
    { fw: "NIST 800-52r2", ctrl: "TLS server configuration" },
    { fw: "ISO 27001", ctrl: "A.8.24 - use of cryptography" },
    { fw: "SOC 2", ctrl: "CC6.7 - restrict transmission of data" },
  ],
  cert: [
    { fw: "CIS", ctrl: "3.10 - encrypt data in transit" },
    { fw: "NIST 800-53", ctrl: "SC-12 - cryptographic key establishment" },
    { fw: "ISO 27001", ctrl: "A.8.24 - use of cryptography" },
    { fw: "SOC 2", ctrl: "CC6.1 - logical access security" },
  ],
  dmarc: [
    { fw: "NIST 800-177", ctrl: "Trustworthy Email (SPF, DKIM, DMARC)" },
    { fw: "CIS", ctrl: "9.2 - email anti-spoofing (DMARC reject)" },
    { fw: "ISO 27001", ctrl: "A.5.14 - information transfer" },
    { fw: "SOC 2", ctrl: "CC6.7 - protect data in transmission" },
  ],
  dnssec: [
    { fw: "NIST 800-81-2", ctrl: "Secure DNS deployment (DNSSEC)" },
    { fw: "CAB Forum", ctrl: "CAA record enforcement" },
    { fw: "CIS", ctrl: "4 - secure configuration" },
    { fw: "ISO 27001", ctrl: "A.8.20 - network security" },
    { fw: "SOC 2", ctrl: "CC6.6 - external threat protection" },
  ],
  host: [
    { fw: "CIS", ctrl: "1 - inventory of enterprise assets" },
    { fw: "NIST 800-53", ctrl: "CM-8 - system component inventory" },
    { fw: "ISO 27001", ctrl: "A.5.9 - inventory of assets" },
    { fw: "SOC 2", ctrl: "CC6.1 - logical access security" },
  ],
  secret: [
    { fw: "OWASP", ctrl: "A02:2021 - cryptographic failures (exposed secrets)" },
    { fw: "OWASP", ctrl: "A05:2021 - security misconfiguration" },
    { fw: "CIS", ctrl: "3 - data protection" },
    { fw: "CIS", ctrl: "16 - application software security" },
    { fw: "NIST 800-53", ctrl: "IA-5 - authenticator management" },
    { fw: "NIST 800-53", ctrl: "AC-3 - access enforcement" },
    { fw: "SOC 2", ctrl: "CC6.1 - logical access security" },
  ],
  intrusion: [
    { fw: "CIS", ctrl: "8 - audit log management" },
    { fw: "CIS", ctrl: "13 - network monitoring and defense" },
    { fw: "NIST 800-53", ctrl: "SI-4 - system monitoring" },
    { fw: "NIST 800-53", ctrl: "IR-4 - incident handling" },
    { fw: "NIST 800-53", ctrl: "AU-6 - audit record review" },
    { fw: "ISO 27001", ctrl: "A.8.16 - monitoring activities" },
    { fw: "ISO 27001", ctrl: "A.5.25 - response to incidents" },
    { fw: "SOC 2", ctrl: "CC7.2 - monitor system components" },
    { fw: "SOC 2", ctrl: "CC7.3 - evaluate security events" },
  ],
  backup: [
    { fw: "CIS", ctrl: "11 - data recovery" },
    { fw: "NIST 800-53", ctrl: "CP-9 - system backup" },
    { fw: "NIST 800-53", ctrl: "CP-10 - system recovery and reconstitution" },
    { fw: "ISO 27001", ctrl: "A.8.13 - information backup" },
    { fw: "ISO 27001", ctrl: "A.17 - business continuity" },
    { fw: "SOC 2", ctrl: "A1.2 - recovery and backup" },
  ],
  config: [
    { fw: "CIS", ctrl: "4 - secure configuration of enterprise assets and software" },
    { fw: "CIS", ctrl: "Benchmark - Docker / Linux hardening" },
    { fw: "NIST 800-53", ctrl: "CM-6 - configuration settings" },
    { fw: "NIST 800-53", ctrl: "CM-7 - least functionality" },
    { fw: "ISO 27001", ctrl: "A.8.9 - configuration management" },
    { fw: "SOC 2", ctrl: "CC6.6 - protect against external threats" },
  ],
  other: [
    { fw: "NIST CSF", ctrl: "Identify / Protect" },
    { fw: "ISO 27001", ctrl: "A.5 - organizational controls" },
  ],
};

export type VerificationState = {
  key: "open" | "acknowledged" | "approved" | "auto-resolved" | "resolved";
  label: string;
  tone: "amber" | "blue" | "green" | "sub";
};

// The honest current state, combining the insight status and any initiative. We
// never claim "verified closed": there is no verification engine yet, so the
// strongest real state is "approved · awaiting remediation".
export function verificationState(insight: Insight, initiative: Initiative | null): VerificationState {
  if (initiative && (initiative.status === "approved" || initiative.status === "executing" || initiative.status === "done")) {
    return { key: "approved", label: "approved · awaiting remediation", tone: "amber" };
  }
  if (initiative && initiative.status === "dismissed" && initiative.decidedBy === "argus-coherence") {
    return { key: "auto-resolved", label: "auto-resolved · superseded", tone: "sub" };
  }
  if (insight.status === "resolved") {
    // Honest resolution: when the close came from a real passing re-scan we say so
    // and date it, with the verifying scan stored as proof; otherwise just resolved.
    const ev = insight.resolutionEvidence as Record<string, unknown> | null;
    const on = insight.resolvedAt ? new Date(insight.resolvedAt).toISOString().slice(0, 10) : null;
    if (ev && typeof ev.verifyingScanEventId === "string") {
      return { key: "resolved", label: on ? `resolved ${on} · verified by re-scan` : "resolved · verified by re-scan", tone: "green" };
    }
    return { key: "resolved", label: on ? `resolved ${on}` : "resolved", tone: "green" };
  }
  if (insight.status === "acknowledged") {
    return { key: "acknowledged", label: "acknowledged · in progress", tone: "blue" };
  }
  return { key: "open", label: "open · not yet actioned", tone: "amber" };
}
