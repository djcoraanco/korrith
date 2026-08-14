import type { Severity } from "@prisma/client";

/*
 * Cybersecurity helpers. Deterministic, no fabrication: a provisional posture
 * score derived from real finding severities, severity bucketing, a finding-type
 * classifier, and a static remediation lookup keyed by type. When nothing has
 * been scored, callers render an honest "not scored yet" instead of a number.
 */

export type SeverityCounts = Record<Severity, number>;

export function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function severityCounts(insights: { severity: Severity }[]): SeverityCounts {
  const c = emptyCounts();
  for (const i of insights) c[i.severity] = (c[i.severity] ?? 0) + 1;
  return c;
}

export function severityPenalty(c: SeverityCounts): number {
  return c.critical * 25 + c.high * 15 + c.medium * 8 + c.low * 4 + c.info * 1;
}

// A provisional posture score (0 to 100, higher is better) from real finding
// severities. Null when nothing has been scanned yet, so the caller shows an
// honest "not scored yet".
export function postureScore(c: SeverityCounts, scanned: boolean): number | null {
  if (!scanned) return null;
  return Math.max(0, 100 - severityPenalty(c));
}

export function scoreTone(score: number): "green" | "amber" | "red" {
  if (score >= 80) return "green";
  if (score >= 50) return "amber";
  return "red";
}

export type FindingType = "headers" | "tls" | "cert" | "dmarc" | "dnssec" | "host" | "secret" | "intrusion" | "backup" | "config" | "other";

export function findingType(insight: { title: string; sourceAgent: string }): FindingType {
  const t = insight.title.toLowerCase();
  // Exposed-secret findings (secret-scan) get their own type so the shared
  // control-map routes them to the right secret controls, not the generic fallback.
  if (insight.sourceAgent === "secret-scan") return "secret";
  // Runtime intrusion signals (crowdsec) get their own type so the shared
  // control-map routes them to detection/monitoring controls.
  if (insight.sourceAgent === "crowdsec") return "intrusion";
  // Recovery-assurance findings (backup-verify) get their own type so the shared
  // control-map routes them to backup/continuity controls.
  if (insight.sourceAgent === "backup-verify") return "backup";
  // Static-analysis findings (sast) are real code security findings; they route to
  // the generic security control-map (the same as vuln-scan SCA findings).
  if (insight.sourceAgent === "sast") return "other";
  // Configuration-posture findings (config-posture) get their own type so the shared
  // control-map routes them to secure-configuration controls, including CIS.
  if (insight.sourceAgent === "config-posture") return "config";
  // Host malware-defence findings (host-malware) are real security findings; they route
  // to the generic security control-map (the recommendation carries the CIS Control 10 /
  // NIST SI-3 mapping). Pinned by source so a title mentioning "host" never misroutes.
  if (insight.sourceAgent === "host-malware") return "other";
  // CMS outdated/vulnerable-component findings (cms-scan) are real security findings; they
  // route to the generic security control-map (the recommendation carries the CIS Control
  // 7 / NIST SI-2 mapping). Pinned by source so a title is never misrouted.
  if (insight.sourceAgent === "cms-scan") return "other";
  if (insight.sourceAgent === "site-posture") {
    if (t.includes("header")) return "headers";
    if (t.includes("tls")) return "tls";
  }
  if (insight.sourceAgent === "cert-watch" || t.includes("certificate") || t.includes("cert ")) return "cert";
  if (t.includes("dmarc") || t.includes("spf") || t.includes("dkim")) return "dmarc";
  if (t.includes("dnssec")) return "dnssec";
  if (t.includes("host")) return "host";
  return "other";
}

// Curated, static remediation text keyed by finding type. Not fabricated data:
// it is advice, shown next to the real finding it applies to.
export const REMEDIATION: Record<FindingType, string> = {
  headers: "Add the missing OWASP secure response headers (HSTS, CSP, X-Frame-Options) at the web server or CDN, then re-scan.",
  tls: "Require TLS 1.2 or 1.3 and install the full certificate chain so clients trust the connection.",
  cert: "Renew or replace the TLS certificate before it expires.",
  dmarc: "Publish SPF, DKIM and a DMARC policy for the domain. Email posture assessment is on the roadmap.",
  dnssec: "Enable DNSSEC at the registrar and DNS provider. DNS posture assessment is on the roadmap.",
  host: "Install the Korrith host agent to assess host posture (cpu, memory, firewall, malware).",
  secret: "Rotate the exposed credential immediately, remove it from source, and move it to a secrets manager or environment configuration, then re-scan to confirm.",
  intrusion: "Review the blocked sources and scenarios in CrowdSec, confirm the bouncer is enforcing decisions, and tune scenarios. This is detection evidence, not a confirmed breach.",
  backup: "Investigate the backup job and the off-box upload: confirm a current backup exists in B2, that it restores cleanly into an isolated scratch database, and that integrity checks pass. A backup that does not recover is not a backup.",
  config: "Apply the secure-configuration fix the check recommends (the misconfiguration scanner provides the specific resolution), then re-scan to confirm the insecure default is closed.",
  other: "Review the finding and remediate, then re-scan to confirm.",
};

// Operational / platform findings describe the platform's own onboarding and
// workflow state (a new client with no sites yet, a site without a domain, a
// host registered, no automation having run) rather than an external security
// weakness of a client's surface. They are real and useful to the operator, but
// they are not client-facing security findings: a client report must never show
// them, and they must never be the executive narrative's highest-leverage item.
// The host-posture gap ("no assigned host") is a genuine security blind spot, not
// operational, so it is explicitly excluded here.
const OPERATIONAL_RE =
  /\bhas no sites?\b|without a domain|sites? without a domain|\bonboarded\b|no domain on record|registered with full coverage|host .*\badded\b|\badded\b|no automation|automation has (ever )?run|has never run|no (events?|agents?|sweeps?|scans?) (recorded|yet|have run|ever)|duplicate sites?|duplicated (site|finding|entr)|consolidate (the |these |duplicate |entries|sites)|data hygiene/i;
const SECURITY_HOST_RE = /no assigned host|hosting posture|host posture|verified host record/i;

export function isOperationalFinding(i: { title: string; recommendation?: string | null; sourceAgent: string; entityType: string }): boolean {
  const text = `${i.title} ${i.recommendation ?? ""}`;
  // SCA (vuln-scan) findings are real security findings (CVEs in our own software),
  // shown in the estate security index and report. They are estate-only by their
  // entityType "platform" (insightsForClient never returns them), not by being
  // classed operational.
  if (i.sourceAgent === "vuln-scan") return false;
  // secret-scan findings are real security findings (exposed secrets in our own
  // software), shown in the estate security index and report exactly like SCA.
  // They are estate-only by their entityType "platform" (insightsForClient never
  // returns them), not by being classed operational.
  if (i.sourceAgent === "secret-scan") return false;
  // crowdsec runtime intrusion indicators: the genuinely actionable scenario flags
  // (exploitation, brute-force targeting our own services) are real security
  // findings. The blocked-VOLUME headline ("blocked N source IPs in 24h") is NOT an
  // exposure: on a default-drop host it is the IPS working, a positive operational
  // signal, so it is classed operational/intel and excluded from the security risk
  // and high tiles (never silently dropped; it stays in the operational section).
  if (i.sourceAgent === "crowdsec") return /\bblocked\s+\d+\s+source\s+ips?\b/i.test(i.title);
  // backup-verify recovery-assurance findings are real estate security findings,
  // estate-only by their entityType "platform", not by being classed operational.
  if (i.sourceAgent === "backup-verify") return false;
  // sast static-analysis findings are real estate security findings (code security
  // bugs in our own software), estate-only by their entityType "platform", not by
  // being classed operational.
  if (i.sourceAgent === "sast") return false;
  // config-posture misconfiguration findings are real estate security findings
  // (insecure configuration of our own host/container/OS), estate-only by their
  // entityType "platform", not by being classed operational.
  if (i.sourceAgent === "config-posture") return false;
  // identity-access findings (MFA not enforced, a new admin, a privileged-count or
  // end-user anomaly, FIM mass-change or an unwired FIM source) are real identity
  // and access security findings, estate-only by their entityType "platform" (a
  // client target records client-scoped), not by being classed operational.
  if (i.sourceAgent === "identity-access") return false;
  // crypto-inventory cryptographic-primitive findings (undersized key, deprecated
  // signature algorithm, weak hashing, unreadable at-rest, classical quantum
  // exposure) are real security findings, estate-only by their entityType "platform",
  // not by being classed operational.
  if (i.sourceAgent === "crypto-inventory") return false;
  // os-patch OS-package patch-posture findings (packages with available security
  // updates, patch lag) are real estate security findings, estate-only by their
  // entityType "platform", not by being classed operational.
  if (i.sourceAgent === "os-patch") return false;
  // host-malware findings (malware detected, a stale or unreadable host scan) are real
  // estate security findings, estate-only by their entityType "platform", not by being
  // classed operational.
  if (i.sourceAgent === "host-malware") return false;
  // cms-scan findings (an outdated or known-vulnerable CMS component on a domain) are real
  // OUTSIDE-IN security findings, client-visible by their entityType "site" (the client's
  // own domain), never operational.
  if (i.sourceAgent === "cms-scan") return false;
  // Data-hygiene findings (duplicate sites, consolidate entries) are operator-only.
  if (/duplicate sites?|duplicated (site|finding|entr)|consolidate (the |these |duplicate |entries|sites)|data hygiene/i.test(text)) return true;
  // The host-posture blind spot is a security finding, never operational.
  if (SECURITY_HOST_RE.test(text)) return false;
  // Platform- and asset-scoped insights are about our own operational state.
  if (i.entityType === "platform" || i.entityType === "asset") return true;
  // Argus reasoning findings about onboarding/registration/automation workflow.
  if (i.sourceAgent === "argus-core" && OPERATIONAL_RE.test(text)) return true;
  return false;
}

export function isSecurityFinding(i: { title: string; recommendation?: string | null; sourceAgent: string; entityType: string }): boolean {
  return !isOperationalFinding(i);
}

// Host-linkage findings ("no assigned host", "assign to estate host", host posture
// cannot be confirmed) are an estate-context concern: they only make sense for our
// own estate infrastructure, where the origin IP is meaningful. In a client report
// or deck they are not external-posture findings, so the client view excludes them
// and renders host posture as the honest "Layer 2 not connected" state instead.
const HOST_LINKAGE_RE =
  /no assigned host|assign to estate host|hosting posture cannot be|host posture cannot be|no verified host record|not linked to a host|no host (connected|assigned)|host (is )?unverifiable/i;
export function isHostLinkageFinding(i: { title: string; recommendation?: string | null; sourceAgent: string; entityType: string }): boolean {
  const text = `${i.title} ${i.recommendation ?? ""}`;
  if (HOST_LINKAGE_RE.test(text)) return true;
  return findingType(i) === "host";
}
