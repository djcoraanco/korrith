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

export type FindingType =
  | "headers" | "tls" | "cert" | "dmarc" | "dnssec" | "host" | "secret" | "intrusion" | "backup" | "config" | "cloud"
  // Finding-detail S1: the high-value types that previously all collapsed to "other", each now distinguished
  // by its capability (or, for exposed services, the site-posture title) so it gets correct per-type WHY /
  // methodology / control-mapping instead of the generic boilerplate. Deterministic classification only.
  | "vuln" | "patch" | "cms" | "nuclei" | "exposed" | "impersonation" | "supplychain" | "ransomware"
  | "other";

// A host-agent finding's sourceAgent encodes the capability and host it was signed for, as
// `host-agent::<capability>::<host>`, so each (capability, host) reconciles independently. The
// CAPABILITY it represents drives classification and control routing exactly like the estate's
// direct reader of the same capability. For an estate direct read the sourceAgent IS the
// capability, so this is the identity there and estate behaviour is unchanged.
export const HOST_AGENT_FINDING_PREFIX = "host-agent::";
export function capabilityOfSource(sourceAgent: string): string {
  if (sourceAgent.startsWith(HOST_AGENT_FINDING_PREFIX)) {
    return sourceAgent.slice(HOST_AGENT_FINDING_PREFIX.length).split("::")[0] || sourceAgent;
  }
  return sourceAgent;
}

export function findingType(insight: { title: string; sourceAgent: string }): FindingType {
  const t = insight.title.toLowerCase();
  const cap = capabilityOfSource(insight.sourceAgent);
  // Exposed-secret findings (secret-scan) get their own type so the shared
  // control-map routes them to the right secret controls, not the generic fallback.
  if (cap === "secret-scan") return "secret";
  // Runtime intrusion signals (crowdsec) get their own type so the shared
  // control-map routes them to detection/monitoring controls.
  if (cap === "crowdsec") return "intrusion";
  // Recovery-assurance findings (backup-verify) get their own type so the shared
  // control-map routes them to backup/continuity controls.
  if (cap === "backup-verify") return "backup";
  // Static-analysis findings (sast) are real code security findings; they route to
  // the generic security control-map (the same as vuln-scan SCA findings).
  if (cap === "sast") return "other";
  // Configuration-posture findings (config-posture) get their own type so the shared
  // control-map routes them to secure-configuration controls, including CIS.
  if (cap === "config-posture") return "config";
  // Cloud-security-posture findings (cloud-posture / CSPM) get their own type so the shared
  // control-map routes them to the CIS AWS Foundations / cloud-security controls.
  if (cap === "cloud-posture") return "cloud";
  // Host malware-defence findings (host-malware) are real security findings; they route
  // to the generic security control-map (the recommendation carries the CIS Control 10 /
  // NIST SI-3 mapping). Pinned by source so a title mentioning "host" never misroutes.
  if (cap === "host-malware") return "other";
  // Infostealer-artifact findings (infostealer-artifacts) are real host-internal security findings (a thief
  // on the box); they route to the generic security control-map (the recommendation carries the CIS Control
  // 10 / NIST SI-3/SI-4 mapping), pinned by capability so a path/family in the title never misroutes them.
  if (cap === "infostealer-artifacts") return "other";
  // OS-patch findings get their own type (patch posture: which OS packages are behind). Identity-access and
  // file-integrity route to the generic security control-map (their recommendations carry the control mapping).
  // Pinned by capability so a host identifier in the title never misroutes them.
  if (cap === "os-patch") return "patch";
  if (cap === "identity-access" || cap === "file-integrity") return "other";
  // Dependency/CVE (vuln-scan), passive-fingerprint (nuclei-scan) and third-party-script (supply-chain)
  // findings each get their own type so the control-map and per-type framing are correct. Pinned by capability.
  if (cap === "vuln-scan") return "vuln";
  if (cap === "nuclei-scan") return "nuclei";
  if (cap === "supply-chain") return "supplychain";
  // Brand-impersonation (a lookalike domain) gets its own external-threat type. Pinned by its capability.
  if (cap === "brand-impersonation-scan") return "impersonation";
  // SBOM findings (copyleft license, package-supply-chain integrity: known-malicious, typosquat, provenance)
  // route to the generic security control-map; their recommendations carry the CIS Control 16 / NIST SR-3..11
  // supply-chain mapping. Pinned by capability so a package name in the title (for example a dependency named
  // with "host" or "cert") never misroutes the finding.
  if (cap === "sbom") return "other";
  // Ransomware-resilience posture findings (an exfil-path exposure, an EDR-killer susceptibility) get their
  // own type so the control-map routes to the NIST CP-9/CP-10/SI-3 + CIS 3/10/11 data-protection and recovery
  // controls, and the framing reads exposure-not-breach. Pinned by capability so the title never misroutes.
  if (cap === "ransomware-posture") return "ransomware";
  // ai-bom findings (an exposed AI key/endpoint, an over-privileged AI account, a shadow-AI grant) route to
  // the generic security control-map; their recommendations carry the EU AI Act / AI AUP / NIST AI RMF
  // mapping. Pinned by capability so an endpoint URL or app name in the title never misroutes.
  if (cap === "ai-bom") return "other";
  // Windows / Active Directory host-posture findings (patch, exposed services, config baseline, AD
  // privileged-account counts, password/MFA policy, risky delegation) route to the generic security
  // control-map; their recommendations carry the CIS / NIST mapping. Pinned by capability so a host name
  // in the title never misroutes.
  if (cap === "windows-host-posture" || cap === "ad-posture") return "other";
  // CMS outdated/vulnerable-component findings (cms-scan outside-in, or the cms-inventory
  // agent inside WordPress) are real security findings routed to the generic security
  // control-map (the recommendation carries the CIS Control 7 / NIST SI-2 mapping). Pinned
  // by capability so a title is never misrouted.
  if (cap === "cms-scan" || cap === "cms-inventory") return "cms";
  if (cap === "site-posture") {
    // An exposed network service (site-posture attack-surface finding) gets its own type. Checked before
    // header/tls; an exposed-service title never contains "header" or "tls", so there is no overlap.
    if (t.includes("exposed service")) return "exposed";
    if (t.includes("header")) return "headers";
    if (t.includes("tls")) return "tls";
  }
  if (cap === "cert-watch" || t.includes("certificate") || t.includes("cert ")) return "cert";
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
  cloud: "Apply the cloud-security fix the CSPM check recommends (block public access, scope the IAM policy, restrict the security group, enable encryption or logging), then re-assess the read-only cloud snapshot to confirm the exposure is closed.",
  // S1 fallbacks (used only when a finding carries no reader-written recommendation; S2 reformats these as
  // ordered steps grounded in the finding's real data). Never fabricated data: advice next to the real finding.
  vuln: "Upgrade the affected dependency to the fixed version (or remove or replace it if no fix is published), redeploy, and re-scan to confirm the CVE clears. Prioritise reachable, actively-exploited (CISA KEV) findings first.",
  patch: "Apply the OS security updates or rebuild from an updated base image, then redeploy and re-scan.",
  cms: "Update the CMS core, plugin or theme to the latest version, then re-scan to confirm the vulnerable version is gone.",
  nuclei: "Remove or restrict the exposed resource the template matched (lock down the admin panel, delete the exposed config or backup file, or patch the fingerprinted version), then re-scan.",
  exposed: "Restrict the exposed service to a private network or VPN rather than the public internet, patch it if the version is vulnerable or end-of-life, then re-scan to confirm it is no longer reachable.",
  impersonation: "Consider a takedown request to the registrar or host, defensive registration of close variants, and monitoring. This is an external-threat signal; Korrith observes and alerts, and never contacts or attacks the lookalike.",
  supplychain: "Remove any known-bad third-party script immediately, add Subresource Integrity to the remaining third-party scripts (or self-host them), review any newly-appeared script, then re-scan.",
  ransomware: "Segment the reachable data stores away from any internet-facing foothold, restrict outbound egress to known destinations, and alert on large internal data reads and on egress to new destinations. Argus can propose a gated, staging-only Layer 3 validation to prove the exfil path with benign markers only.",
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
  // The capability behind the finding. For a host-agent finding this is the capability it was
  // signed for; for an estate direct read it is the sourceAgent itself, so estate behaviour is
  // unchanged. The classification below keys on the capability so an agent finding is treated
  // exactly like the estate's direct read of the same capability.
  const cap = capabilityOfSource(i.sourceAgent);
  // SCA (vuln-scan) findings are real security findings (CVEs in our own software),
  // shown in the estate security index and report. They are estate-only by their
  // entityType "platform" (insightsForClient never returns them), not by being
  // classed operational.
  if (cap === "vuln-scan") return false;
  // secret-scan findings are real security findings (exposed secrets in our own
  // software), shown in the estate security index and report exactly like SCA.
  // They are estate-only by their entityType "platform" (insightsForClient never
  // returns them), not by being classed operational.
  if (cap === "secret-scan") return false;
  // crowdsec runtime intrusion indicators: the genuinely actionable scenario flags
  // (exploitation, brute-force targeting our own services) are real security
  // findings. The blocked-VOLUME headline ("blocked N source IPs in 24h") is NOT an
  // exposure: on a default-drop host it is the IPS working, a positive operational
  // signal, so it is classed operational/intel and excluded from the security risk
  // and high tiles (never silently dropped; it stays in the operational section).
  if (cap === "crowdsec") return /\bblocked\s+\d+\s+source\s+ips?\b/i.test(i.title);
  // backup-verify recovery-assurance findings are real estate security findings,
  // estate-only by their entityType "platform", not by being classed operational.
  if (cap === "backup-verify") return false;
  // sast static-analysis findings are real estate security findings (code security
  // bugs in our own software), estate-only by their entityType "platform", not by
  // being classed operational.
  if (cap === "sast") return false;
  // config-posture misconfiguration findings are real estate security findings
  // (insecure configuration of our own host/container/OS), estate-only by their
  // entityType "platform", not by being classed operational.
  if (cap === "config-posture") return false;
  // cloud-posture (CSPM) findings (a public bucket, an open security group, an over-permissive IAM
  // policy, unencrypted storage, logging disabled, a public database) are real cloud-security findings.
  // The estate's own cloud records estate-scoped (entityType "platform"); a client's authorized cloud
  // records client-scoped (entityType "client"). Never operational.
  if (cap === "cloud-posture") return false;
  // identity-access findings (MFA not enforced, a new admin, a privileged-count or
  // end-user anomaly, FIM mass-change or an unwired FIM source) are real identity
  // and access security findings, estate-only by their entityType "platform" (a
  // client target records client-scoped), not by being classed operational.
  if (cap === "identity-access") return false;
  // crypto-inventory cryptographic-primitive findings (undersized key, deprecated
  // signature algorithm, weak hashing, unreadable at-rest, classical quantum
  // exposure) are real security findings, estate-only by their entityType "platform",
  // not by being classed operational.
  if (cap === "crypto-inventory") return false;
  // os-patch OS-package patch-posture findings (packages with available security
  // updates, patch lag) are real estate security findings, estate-only by their
  // entityType "platform", not by being classed operational.
  if (cap === "os-patch") return false;
  // host-malware findings (malware detected, a stale or unreadable host scan) are real
  // estate security findings, estate-only by their entityType "platform", not by being
  // classed operational.
  if (cap === "host-malware") return false;
  // infostealer-artifacts findings (a confirmed infostealer artifact, a low-confidence indicator, a stale
  // or unreadable deep-check) are real estate host security findings, estate-only by their entityType
  // "platform", never operational.
  if (cap === "infostealer-artifacts") return false;
  // file-integrity findings (modified core/plugin files, a tamper or injection indicator) are
  // real security findings reported by the WordPress plugin, never operational.
  if (cap === "file-integrity") return false;
  // sbom package-supply-chain integrity findings (a CONFIRMED malicious dependency, a typosquat near-miss,
  // missing/weak SLSA provenance) are real estate security findings, estate-only by their entityType
  // "platform". The copyleft-license note and the coverage-unavailable note are licensing/governance items,
  // not external security weaknesses, so they stay operational (their existing classification).
  if (cap === "sbom") return !/malicious package confirmed|typosquat|provenance/i.test(text);
  // ransomware-resilience posture findings (a data-exfiltration-path exposure, an EDR-killer susceptibility)
  // are real estate security findings, estate-only by their entityType "platform" (a client target records
  // client-scoped), not by being classed operational.
  if (cap === "ransomware-posture") return false;
  // cms-scan findings (an outdated or known-vulnerable CMS component on a domain) are real
  // OUTSIDE-IN security findings, client-visible by their entityType "site" (the client's
  // own domain), never operational.
  if (cap === "cms-scan") return false;
  // supply-chain findings (a known-bad third-party script, script-set drift, missing SRI on
  // a domain) are real OUTSIDE-IN security findings, client-visible by their entityType
  // "site" (the client's own domain), never operational.
  if (cap === "supply-chain") return false;
  // nuclei-scan findings (a passive web template match on a domain) are real OUTSIDE-IN
  // security findings, client-visible by their entityType "site", never operational.
  if (cap === "nuclei-scan") return false;
  // ai-bom findings (an exposed AI key/endpoint or over-privileged AI account on the
  // estate) are real estate security findings, estate-only by their entityType "platform".
  if (cap === "ai-bom") return false;
  // Windows / Active Directory host-posture findings (reported by the Windows/AD host agent) are real
  // security findings, client-scoped by their entityType (a client host), never operational.
  if (cap === "windows-host-posture" || cap === "ad-posture") return false;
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

// The ONE reconciled classification of a scope's open insights into the buckets the surfaces render,
// so the Dashboard feed and the Cybersecurity page never disagree about where a finding lives. Every
// open insight lands in exactly one of three buckets, with a clear home on BOTH surfaces:
//   - security:    a real security finding, shown in the findings list and counted in the severity
//                  tiles and the posture trend (an Argus-authored risk counts here too);
//   - operational: an operational/onboarding/data-hygiene item or an Argus recommendation, shown in
//                  the operational panel (an initiative, never a severity tile);
//   - hidden:      CLIENT ONLY, a host-linkage finding. Host linkage is an estate-context concern; for
//                  a client it is rendered as the honest "Layer 2 not connected" host-posture STATE,
//                  never as a client finding, so it is on NEITHER the client feed nor the client
//                  findings list (parity with the client report, which excludes it the same way).
// For the estate, hidden is always empty (the estate owns its infrastructure, so host linkage is a
// real estate finding and stays in security). security + operational is therefore the set BOTH surfaces
// render, and its size is the reconciled "open insights" count.
export type ClassifiedInsights<T> = { security: T[]; operational: T[]; hidden: T[]; withHome: T[] };

export function classifyScopeInsights<T extends { title: string; recommendation?: string | null; sourceAgent: string; entityType: string }>(
  rows: T[],
  scopeKind: "estate" | "client"
): ClassifiedInsights<T> {
  const security: T[] = [];
  const operational: T[] = [];
  const hidden: T[] = [];
  for (const r of rows) {
    if (isOperationalFinding(r)) { operational.push(r); continue; }
    if (scopeKind === "client" && isHostLinkageFinding(r)) { hidden.push(r); continue; }
    security.push(r);
  }
  return { security, operational, hidden, withHome: [...security, ...operational] };
}

// A per-client grouping of finding rows for the estate "grouped by client" view. The load-bearing
// property: it enumerates EVERY active client, so a tracked client whose only findings are below the
// risk/warning tier (e.g. an action-level supply-chain SRI) or are external-threat (attributed to the
// estate roll-up) STILL appears, with an honest-empty group rather than being silently omitted. This
// keeps the active-client set identical to "Clients at risk" and "Clients & sites under watch", which
// both enumerate all active clients directly. A client/site finding groups under its brand; an
// estate-scoped (host-internal or external-threat) finding groups under the estate label. Estate last,
// clients alphabetical, matching the other surfaces. Pure: changes no finding, severity or score.
export type ClientGroupRow = { attribution: { label: string; kind: "client" | "estate" } };
export type ClientFindingGroup<T> = { label: string; kind: "client" | "estate"; rows: T[] };

export function groupFindingsByClient<T extends ClientGroupRow>(rows: T[], activeClientLabels: string[]): ClientFindingGroup<T>[] {
  // Seed the label order with EVERY active client (so a client with no displayed finding still appears),
  // then add any other label that carries a finding (defensive: an archived client's still-open finding,
  // or the estate label). The active-client seed is what fixes the silent omission.
  const kindByLabel = new Map<string, "client" | "estate">();
  for (const label of activeClientLabels) kindByLabel.set(label, "client");
  for (const r of rows) if (!kindByLabel.has(r.attribution.label)) kindByLabel.set(r.attribution.label, r.attribution.kind);

  const byLabel = new Map<string, T[]>();
  for (const r of rows) {
    const arr = byLabel.get(r.attribution.label) ?? [];
    arr.push(r);
    byLabel.set(r.attribution.label, arr);
  }

  return [...kindByLabel.keys()]
    .map((label) => ({ label, kind: kindByLabel.get(label)!, rows: byLabel.get(label) ?? [] }))
    .sort((a, b) => {
      const ae = a.kind === "estate", be = b.kind === "estate";
      if (ae !== be) return ae ? 1 : -1; // estate last
      return a.label.localeCompare(b.label);
    });
}
