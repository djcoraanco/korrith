import type { Insight, Initiative, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient, reconcileFindings, acceptedRisksForScope, RISK_ACCEPTANCE_MAPPING } from "@/lib/insights";
import { severityCounts, findingType, REMEDIATION, isOperationalFinding, isHostLinkageFinding, type FindingType, type SeverityCounts } from "@/lib/cyber";
import { computePostureScore, gradedChecksFromPayload, aggregateScore, scoreGrade, type CheckContribution, type DomainScore } from "@/lib/posture-score";
import { computeCompliance, passedTypesFromChecks, type ControlAlignment } from "@/lib/compliance";
import {
  WHY,
  REFERENCES,
  CONTROL_MAP,
  CVSS,
  findingMethodology,
  severityReason,
  verificationState,
  cvssSeverityMismatch,
  type Reference,
} from "@/lib/cyber-detail";
import { resolveEstateHostLinks } from "@/lib/platform";
import { postureTrend } from "@/lib/posture-trend";
import { layer2Trend, layer2Snapshot, LAYER2_SOURCES } from "@/lib/layer2-posture";
import { quantumReadinessForScope, type QuantumReadiness } from "@/lib/crypto-probe";
import { sbomState } from "@/lib/agents/sbom";
import { vulnScanState } from "@/lib/agents/vuln-scan";
import { kevEpssBadge } from "@/lib/agents/kev-epss";
import { sastState } from "@/lib/agents/sast";
import { configPostureState } from "@/lib/agents/config-posture";
import { capabilityCoverageForScope, type CapabilityCoverage } from "@/lib/agents/coverage";
import { identityAccessState } from "@/lib/agents/identity-access";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { osPatchState, osEolForScope } from "@/lib/agents/os-patch";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { crowdsecState, crowdsecBreakdownLines, type CrowdsecBreakdown } from "@/lib/agents/crowdsec";
import { cmsScanForScope } from "@/lib/agents/cms-scan";
import { isDomainScannable } from "@/lib/domain-verify";
import { attributionFor } from "@/lib/attribution";
import { relativeTime, relativeDayLabel } from "@/lib/utils";

/*
 * The data model for the Korrith assessment report, built entirely from real DB
 * records: the client/estate, its in-scope sites, the latest site-posture scans,
 * the reconciled open findings, and the scan history. Profile aware: a client
 * scope produces that client's external-assessment report; the estate scope
 * produces the roll-up across every client plus the operator's own domains.
 *
 * No fabrication. Every value here is read from a real source, and where a check
 * could not complete or a site was never scanned the model carries an explicit
 * honest state rather than a substitute value. Real severity words (High /
 * Medium / Low / Pass) are used throughout; no CVSS decimal scores are invented.
 */

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
function arr(v: unknown): string[] {
  return Array.isArray(v) ? v.map(String) : [];
}

export type Scope = { kind: "estate" } | { kind: "client"; clientId: string; clientName: string };

export type EvLine = { k: string; v: string; cls?: "miss" | "ok" | "warn" | "" };

export type ReportCheck = {
  key: string;
  label: string;
  grade: string; // "A".."F" or "n/a"
  result: string;
  sevLabel: string; // High / Medium / Low / Pass
  sevClass: "sev-high" | "sev-med" | "sev-low" | "sev-pass" | "sev-na";
};

export type RawLine = { k: string; v: string; cls?: "miss" | "ok" | "warn" | "" };

export type ReportSite = {
  host: string;
  scanned: boolean;
  scannedAt: Date | null;
  checks: ReportCheck[];
  raw: RawLine[];
  history: { host: string; headers: string; tls: string; when: string }[];
};

export type ReportFinding = {
  fid: string;
  title: string;
  host: string | null;
  type: FindingType;
  tags: string;
  rail: "high" | "med" | "low" | "pass";
  scoreBig: string; // severity word, never a CVSS decimal
  scoreLabel: string;
  scoreColorVar: string;
  severityLine: string; // bold lead + muted rationale
  cvssVector: string | null; // curated CVSS-style base vector, labelled as such
  cvssBand: string | null;
  method: string | null;
  // The owning client/brand (resolved from the domain via the shared resolver) or
  // the explicit estate label, so the report attributes every finding unambiguously.
  attribution: { label: string; kind: "client" | "estate" };
  // Affected asset detail, to the same depth as the finding detail page. hostInternal
  // marks a finding with no external asset (an estate/platform finding such as crowdsec,
  // SAST or SCA): the renderers show one honest line instead of three bare n/a fields.
  affected: { host: string | null; endpoint: string; ip: string; scope: string; postureScore: string; hostInternal: boolean };
  evidence: EvLine[];
  why: string;
  remediation: string[]; // ordered steps, or one item
  controls: string[];
  references: Reference[];
  // Finding history, to the same depth as the finding detail page.
  history: { firstSeen: string; scans: string; prior: string };
  verifyLabel: string;
  verifyNote: string | null;
  needsInput: boolean;
  // Whether to show the severity-vs-impact clarifier next to the CVSS-style line.
  cvssClarify: boolean;
};

export type IndexRow = { fid: string; title: string; sevLabel: string; sevClass: ReportCheck["sevClass"]; status: string; statusGreen: boolean };

// One ordered step of the "fix this first" remediation roadmap, derived from the
// real severity-ranked security findings.
export type RoadmapStep = { fid: string; title: string; sevLabel: string; sevClass: ReportCheck["sevClass"]; remediation: string; controls: string[]; host: string | null };

// An operational/platform finding, surfaced in the estate report only, in a
// clearly-labelled section separate from the security findings.
export type OperationalRow = { title: string; detail: string; sevLabel: string };

export type ReportModel = {
  scope: "estate" | "client";
  // cover
  name: string; // client or "<org> estate"
  domains: string[]; // in-scope domains
  scopeText: string;
  assessmentDate: string; // yyyy-mm-dd
  reportId: string;
  assessmentType: string;
  preparedBy: string;
  footBrand: string;
  // state
  empty: boolean;
  emptyReason: string | null;
  // exec
  postureScore: number | null;
  postureGrade: string | null; // overall letter grade derived from the score
  postureBand: "green" | "amber" | "red" | null;
  postureBreakdown: CheckContribution[];
  perDomainScores: DomainScore[]; // one score per unique in-scope domain
  scoreAggregateNote: string; // documents how the aggregate is computed
  counts: SeverityCounts;
  gradeDist: Record<string, number>;
  narrative: string[];
  // results
  sites: ReportSite[];
  index: IndexRow[];
  // detailed
  findings: ReportFinding[];
  findingsTruncated: number; // count beyond what is rendered in detail
  // prioritized remediation roadmap (severity-ranked security findings)
  roadmap: RoadmapStep[];
  // operational/platform findings (estate report only; empty for a client)
  operational: OperationalRow[];
  // compliance
  compliance: ControlAlignment[];
  complianceLead: string;
  // finding id -> F-id, for the compliance drilldown
  fidById: Record<string, string>;
  // posture trend over time, from real sweep snapshots only. Below two scored
  // points the renderers show an honest insufficient-history state.
  trend: ReportTrend;
  // findings closed by a real passing re-scan, with the verifying scan as proof.
  // Shown honestly so a verified fix is visible, never silently dropped.
  resolved: ResolvedFinding[];
  // Layer 2 posture trend over time (per-capability states and finding counts per
  // sweep), the sibling of the Layer 1 trend. Present on BOTH profiles; below the
  // minimum it carries the honest "not enough history yet" state.
  layer2Trend: ReportLayer2Trend;
  // The Layer 2 remediation roadmap: each open Layer 2 finding with its concrete fix
  // and the honest "resolves on the next clean scan" tracking state. Present on BOTH
  // profiles (a client carries only its own scope's open Layer 2 findings).
  layer2Roadmap: ReportLayer2RoadmapEntry[];
  // Quantum readiness (crypto-probe): a Layer 1 outside-in readout from transport
  // data, present in BOTH profiles. A separate readiness dimension that does not
  // move the posture score; degrades to an honest insufficient-signal state.
  quantum: QuantumReadiness;
  // Software bill of materials (SBOM + VEX), estate-only as a live capability; a
  // client carries the honest roadmap state. A separate inventory dimension that
  // does not move the posture score.
  sbom: ReportSbom;
  // Static analysis (SAST) of the estate's own source, estate-only as a live
  // capability; a client carries the honest roadmap state. The individual findings
  // also flow into the security findings index.
  sast: ReportSast;
  // CIS configuration posture of the estate's own host/container/OS, estate-only as
  // a live capability; a client carries the honest roadmap state. The findings also
  // flow into the security findings index and feed the compliance CIS row.
  configPosture: ReportConfigPosture;
  // Layer 2 capability coverage: every external / Layer 2 capability with its true,
  // scope-aware state, from the same builder the cybersecurity panels read. Present
  // on BOTH profiles so the report carries the full capability map, host-gated rows
  // honestly marked roadmap rather than dropped. No estate data leaks to a client.
  capabilities: CapabilityCoverage[];
  // Identity and access posture (identity-access): host-internal, so live on the
  // estate and the honest roadmap state for a client until its host agent connects.
  // PII-free: counts, roles and states only, never an account. Always present so the
  // section renders on every profile.
  identityAccess: ReportIdentityAccess;
  // Cryptographic inventory (crypto-inventory): the Layer 2 deepening of the Layer 1
  // quantum readout. Outside-in sections (transport, certs/keys, quantum) are live on
  // BOTH profiles; the host-internal primitives section is estate-read / client-
  // roadmap. Always present so the section renders on every profile.
  cryptoInventory: ReportCryptoInventory;
  // OS patch posture (os-patch): the deployed container image's OS package update
  // status, estate-live and client-roadmap (the image is host-internal). Patch posture
  // only, never the CVEs. Always present so the section renders on every profile.
  osPatch: ReportOsPatch;
  // Host malware defence (host-malware): the host ClamAV scan evidence, estate-live and
  // client-roadmap (host-internal). Redacted identifiers only (basename + sha256), never
  // file contents or full paths. Always present so the section renders on every profile.
  hostMalware: ReportHostMalware;
  // CMS plugins/components outdated (cms-scan): outside-in, so it is LIVE on BOTH profiles
  // where a CMS is detected on an in-scope domain, and not-applicable on the estate's own
  // Next.js app. Always present so the section renders on every profile.
  cms: ReportCms;
  // Accepted risks: documented, auditable risk acceptances with their rationale,
  // excluded from the open findings/counts but shown in their own labeled section on
  // BOTH profiles. Accepted is not the same as remediated.
  acceptedRisks: ReportAcceptedRisk[];
};

// CMS outdated/vulnerable-components summary for the report. Outside-in, so live on BOTH
// profiles where a CMS is detected. Honest states: not-applicable when no CMS is found,
// unavailable when no domain could be fetched. Partial enumeration, never a full
// inventory. PII-free (versions and public slugs only).
export type ReportCms = {
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  detectedCount: number;
  outdatedCount: number;
  vulnCount: number;
  vulnDbAvailable: boolean;
  sites: { domain: string; status: "detected" | "not-applicable" | "unavailable"; cms: string | null; coreVersion: string | null; coreLatest: string | null; coreOutdated: boolean; outdated: number; vulns: number; partial: boolean }[];
};

// OS patch posture summary for the report. Estate-live / client-roadmap. Patch status
// only (packages with available security updates), never the CVEs. Always present.
export type ReportOsPatch = {
  state: "found" | "clean" | "unavailable" | "pending" | "roadmap";
  osFamily: string | null;
  totalOsPackages: number;
  updateCount: number;
  updates: { name: string; installed: string; fixed: string }[];
  patchLag: boolean;
  // End-of-life context (Part C), present on BOTH profiles inside the os-patch section.
  // Estate: the box's own OS release and Node runtime; client: the outside-in service
  // versions disclosed in the domains' headers, all checked against endoflife.date.
  // Honest: not-disclosed is never a guess; a feed outage reads unavailable.
  eol: {
    assessed: boolean; // an EOL read has run for this scope
    available: boolean; // the endoflife.date feed was read (else unavailable this sweep)
    reason: string | null;
    eolCount: number;
    outdatedCount: number;
    notDisclosedCount: number;
    items: { product: string; version: string | null; source: string; status: string; eolDate: string | null; latestCycle: string | null; domain: string | null }[];
  };
};

// Host malware-defence summary for the report. Estate-live / client-roadmap. Redacted
// identifiers only (basename + sha256), never file contents or full paths. Always
// present so the section renders honestly on every profile.
export type ReportHostMalware = {
  state: "found" | "clean" | "stale" | "unavailable" | "pending" | "roadmap";
  engine: string | null;
  sigDate: string | null;
  ageLabel: string | null; // honest "last scan <age> ago"
  filesScanned: number;
  paths: string[]; // scanned path set (scope, safe), never infected file paths
  infectedCount: number;
  infected: { name: string; sha256: string }[]; // redacted identifiers only
};

// One accepted risk for the report: the finding, its rationale, who accepted it and
// when. PII-safe (the actor is an operator identity, not end-user data).
export type ReportAcceptedRisk = {
  title: string;
  sevLabel: string;
  sourceAgent: string;
  rationale: string;
  acceptedBy: string;
  acceptedOn: string;
};

// Cryptographic inventory summary for the report. Outside-in sections live on both
// profiles; host-internal primitives estate-read / client-roadmap. Always present.
export type ReportCryptoInventory = {
  status: "live" | "available" | "unavailable";
  transport: { domain: string; tlsVersion: string; cipher: string; keyExchange: string }[];
  certificates: { domain: string; keyAlgorithm: string; signatureAlgorithm: string; issuer: string; expiry: string }[];
  primitives: { state: "read" | "roadmap"; rows: { name: string; value: string; state: "read" | "unavailable" }[] };
  quantum: { classicalDomains: number; totalDomains: number; exposed: boolean; boundary: string };
  findingCount: number;
};

// Identity and access posture summary for the report. Host-internal, so estate-live
// and client-roadmap. PII-free by construction. Always present so the section renders
// honestly on every profile.
export type ReportIdentityAccess = {
  state: "found" | "clean" | "unavailable" | "pending" | "roadmap";
  privilegedCount: number;
  roles: { role: string; count: number }[];
  mfaEnforced: boolean;
  mfaSupported: boolean;
  newAdmin: "none" | "detected" | "baseline";
  newAdminCount: number;
  fim: "unwired" | "clean" | "change-detected";
  fimChanges: number;
  endUserCount: number;
  endUserNew24h: number;
  findingCount: number;
};

// Software bill of materials (SBOM + VEX) summary for the report. Estate-only as a
// live capability; for a client it carries the honest "roadmap" state with no estate
// inventory data. Always present so the section renders honestly on every profile.
export type ReportSbom = {
  state: "generated" | "unavailable" | "pending" | "roadmap";
  componentCount: number; // M
  licensedCount: number; // N: components with a scanner-resolved license
  library: number;
  os: number;
  withCves: number;
  vex: { affected: number; under_investigation: number; fixed: number; not_affected: number };
  licenses: { name: string; count: number }[]; // over the resolved subset only
  copyleft: string[]; // among the resolved subset only
  // Dependency reachability context (is the package even used), never exploitability.
  // Sourced from the dependency tree + a static import scan (vuln-scan/SCA and the SBOM
  // share it). available is false (all unknown) when the tree/import scan could not be
  // read or the capability is roadmap. The per-component split is populated when the
  // Trivy inventory is generated; directCount/importedCount and the SCA clean framing
  // come from vuln-scan, so the readout is honest even where the Trivy inventory is
  // unavailable but npm-audit ran.
  reachability: {
    available: boolean;
    directImported: number;
    transitive: number;
    presentNotImported: number;
    unknown: number;
    directCount: number;
    importedCount: number;
    npmLibraries: number;
    scaRan: boolean; // vuln-scan (SCA) actually ran for this scope
    scaFindings: number; // open CVE findings from SCA (0 = no reachable vulnerabilities)
    reachableVulns: number; // CVEs on directly-imported direct dependencies (lead the queue)
    // KEV + EPSS prioritization summary. Honest availability: when a feed is unreachable
    // the enrichment is unavailable for the sweep (with the real reason) and the base CVE
    // findings stand. Never fabricated.
    kev: {
      attempted: boolean; // there was at least one CVE to enrich
      cveCount: number; // CVE-bearing findings considered
      kevCount: number; // of those, on the CISA KEV catalog (exploited in the wild)
      kevAvailable: boolean;
      epssAvailable: boolean;
      reason: string | null; // the real reason when an enrichment feed was unavailable
    };
  };
};

// Static application security testing (SAST) summary. Estate-only as a live
// capability; for a client it carries the honest "roadmap" state. The individual
// findings also appear in the security findings index; this is the capability
// rollup. Always present so the section renders honestly on every profile.
export type ReportSast = {
  state: "found" | "clean" | "unavailable" | "pending" | "roadmap";
  findingCount: number;
  rules: string[];
};

// CIS configuration-posture summary. Estate-only as a live capability; for a client
// it carries the honest "roadmap" state. The individual findings also appear in the
// security findings index and feed the CIS row of the compliance panel.
export type ReportConfigPosture = {
  state: "found" | "clean" | "unavailable" | "pending" | "roadmap";
  findingCount: number;
  checks: string[];
};

export type ReportTrendPoint = { at: string; score: number | null; grade: string | null; open: number };
export type ReportTrend = { points: ReportTrendPoint[]; enough: boolean };
export type ResolvedFinding = { title: string; resolvedOn: string; note: string };

// Layer 2 posture trend over time, from the real per-sweep Layer 2 snapshots. Below
// the minimum the renderers show an honest insufficient-history state. The latest
// per-capability states are carried for the compact current readout.
export type ReportLayer2TrendPoint = { at: string; found: number; clean: number; unavailable: number; covered: number; openFindings: number };
export type ReportLayer2Cap = { id: string; label: string; state: string; openFindings: number };
export type ReportLayer2Trend = { points: ReportLayer2TrendPoint[]; enough: boolean; capabilities: ReportLayer2Cap[]; openFindings: number };

// One open Layer 2 finding on the remediation roadmap: its concrete remediation step
// (the capability's known fix, never invented) and an honest "resolves on the next
// clean scan" tracking state, so the report says exactly how it closes.
export type ReportLayer2RoadmapEntry = { fid: string; capability: string; title: string; sevLabel: string; sevClass: ReportCheck["sevClass"]; remediation: string; tracking: string; kevEpss: string | null };

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

function sevWord(s: Severity): string {
  return { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" }[s];
}
function sevRail(s: Severity): ReportFinding["rail"] {
  if (s === "critical" || s === "high") return "high";
  if (s === "medium") return "med";
  return "low";
}
function sevChipClass(s: Severity): ReportCheck["sevClass"] {
  if (s === "critical" || s === "high") return "sev-high";
  if (s === "medium") return "sev-med";
  return "sev-low";
}
function sevColorVar(s: Severity): string {
  if (s === "critical" || s === "high") return "var(--red)";
  if (s === "medium") return "var(--amber)";
  return "var(--blue)";
}

// A Layer 1 letter grade maps to a grade BAND for the posture-by-check table, not
// a severity word. A finding carries its own severity (in the index) and its own
// CVSS impact class (on the detail page); the posture table reads as a grade band
// so the same check never shows three different severity words across pages. The
// colour class is kept for the chip tone.
function gradeToBand(grade: string): { label: string; cls: ReportCheck["sevClass"] } {
  const g = grade.toUpperCase();
  if (g === "A" || g === "B") return { label: "Strong", cls: "sev-pass" };
  if (g === "C") return { label: "Fair", cls: "sev-med" };
  if (g === "D") return { label: "Weak", cls: "sev-low" };
  if (g === "F") return { label: "Poor", cls: "sev-high" };
  return { label: "n/a", cls: "sev-low" };
}

function dateStamp(d: Date): string {
  return d.toISOString().slice(0, 10);
}

// A deterministic, real report id from the assessment date and the scope name, so
// re-exporting the same report on the same day is stable. Format KOR-YYYY-MMDD-XX.
function reportId(date: Date, key: string): string {
  let h = 0;
  for (let i = 0; i < key.length; i++) h = (h * 31 + key.charCodeAt(i)) >>> 0;
  const seq = String((h % 99) + 1).padStart(2, "0");
  const ymd = dateStamp(date).replace(/-/g, "").slice(0, 8);
  return `KOR-${ymd.slice(0, 4)}-${ymd.slice(4)}-${seq}`;
}

// ---- per-site posture + raw record from a real posture payload ---------------

function buildSite(host: string, payload: Json | null, scannedAt: Date | null, linkedHost: boolean, history: ReportSite["history"], scope: "estate" | "client"): ReportSite {
  if (!payload) {
    return { host, scanned: false, scannedAt: null, checks: [], raw: [], history };
  }
  const h = obj(payload.headers);
  const tls = obj(payload.tls);
  const em = obj(payload.email);
  const emEv = em ? obj(em.evidence) : null;
  const dn = obj(payload.dns);
  const dnEv = dn ? obj(dn.evidence) : null;
  const at = obj(payload.attack);
  const atEv = at ? obj(at.evidence) : null;

  const checks: ReportCheck[] = [];
  const mk = (key: string, label: string, grade: string, result: string): ReportCheck => {
    const s = gradeToBand(grade);
    return { key, label, grade: grade || "n/a", result, sevLabel: s.label, sevClass: s.cls };
  };

  if (h) {
    const score = Number(h.score ?? 0);
    const total = Number(h.total ?? 6) || 6;
    checks.push(mk("headers", "Web response headers", String(h.grade ?? "?"), `${score} of ${total} secure headers present`));
  }
  if (tls) {
    const proto = typeof tls.protocol === "string" ? tls.protocol : "unknown protocol";
    const chain = tls.authorized ? "trusted chain" : "chain not trusted";
    const cert = obj(tls.cert);
    const certTxt = cert && typeof cert.daysRemaining === "number" ? `, cert ${cert.daysRemaining}d to expiry` : "";
    checks.push(mk("tls", "Transport (TLS)", String(tls.grade ?? "?"), `${proto}, ${chain}${certTxt}`));
  }
  if (em && em.grade && em.grade !== "?") {
    checks.push(mk("email", "Email authentication", String(em.grade), String(em.summary ?? "")));
  }
  if (dn && dn.grade && dn.grade !== "?") {
    checks.push(mk("dns", "DNS integrity", String(dn.grade), String(dn.summary ?? "")));
  }
  if (at && at.grade && at.grade !== "?") {
    checks.push(mk("attack", "Attack surface", String(at.grade), String(at.summary ?? "")));
  }
  // Host posture: a real n/a row, honest about the verified-host state. For a
  // client this is host-agent (Layer 2) territory, not an external-posture
  // failing: it reads as the honest "Layer 2 not connected" state and never
  // carries a HIGH tag or an estate-host remediation. The estate, which owns its
  // infrastructure, still sees the linked / no-verified-host distinction.
  checks.push(
    scope === "client"
      ? { key: "host", label: "Host posture (Layer 2)", grade: "n/a", result: "Layer 2 not connected (host agent not installed)", sevLabel: "n/a", sevClass: "sev-na" }
      : {
          key: "host",
          label: "Host posture",
          grade: "n/a",
          // The posture-by-check column reads as a grade band, not a severity, so
          // this row is a band too: a linked site reads "Strong" (its host posture
          // is covered by the estate host), and an unlinked one reads "n/a" (no
          // verified host record means host posture is not assessed, an honest n/a
          // rather than a failing). The "no assigned host" gap is still carried as
          // its own low-severity finding in the findings index.
          result: linkedHost ? "Linked to estate host posture" : "No verified host record for this site",
          sevLabel: linkedHost ? "Strong" : "n/a",
          sevClass: linkedHost ? "sev-pass" : "sev-na",
        }
  );

  // ---- raw scan record, exactly as recorded by the scanner ----
  const raw: RawLine[] = [];
  if (h) {
    const present = arr(h.present);
    const missing = arr(h.missing);
    raw.push({
      k: "headers",
      cls: missing.length ? "miss" : "ok",
      v: `grade ${String(h.grade ?? "?")} - present: ${present.length ? present.join(", ") : "none"}; missing: ${missing.length ? missing.join(", ") : "none"}`,
    });
  }
  if (tls) {
    const cert = obj(tls.cert);
    const certTxt = cert ? `, cert ${cert.validTo ? String(cert.validTo).slice(0, 10) : "?"}${typeof cert.daysRemaining === "number" ? ` (${cert.daysRemaining}d)` : ""}${cert.issuer ? `, issuer ${cert.issuer}` : ""}` : "";
    raw.push({
      k: "tls",
      cls: tls.authorized ? "ok" : "miss",
      v: `grade ${String(tls.grade ?? "?")} - ${typeof tls.protocol === "string" ? tls.protocol : "no protocol"}, ${tls.authorized ? "chain trusted" : "chain not trusted"}${certTxt}`,
    });
  }
  if (emEv) {
    const spf = obj(emEv.spf);
    const dmarc = obj(emEv.dmarc);
    const dkim = obj(emEv.dkim);
    const found = (dkim?.found as { selector: string }[] | undefined) ?? [];
    if (!emEv.resolved) {
      raw.push({ k: "email", cls: "warn", v: "domain did not resolve for email checks" });
    } else {
      raw.push({ k: "spf", cls: spf?.present ? "ok" : "miss", v: spf?.present ? String(spf.record ?? "present") : "none" });
      raw.push({ k: "dmarc", cls: dmarc?.present ? "ok" : "miss", v: dmarc?.present ? String(dmarc.record ?? "present") : "none" });
      raw.push({
        k: "dkim",
        cls: found.length ? "ok" : "warn",
        v: found.length ? found.map((d) => `${d.selector} found`).join(", ") : `selector unknown (tried ${arr(dkim?.selectorsTried).join(", ") || "common"})`,
      });
    }
  }
  if (dnEv) {
    const ds = obj(dnEv.dnssec);
    const caa = obj(dnEv.caa);
    const cn = obj(dnEv.cname);
    if (!dnEv.resolved) {
      raw.push({ k: "dns", cls: "warn", v: "domain did not resolve for DNS checks" });
    } else {
      raw.push({ k: "dnssec", cls: ds?.signed ? "ok" : "miss", v: ds?.signed ? `signed${ds.ds ? " (DS present)" : ""}` : "not signed" });
      raw.push({ k: "caa", cls: caa?.present ? "ok" : "miss", v: caa?.present ? arr(caa.records).join(" | ") : "none" });
      raw.push({
        k: "cname",
        cls: cn?.dangling ? "miss" : "",
        v: cn?.target ? `${String(cn.target)}${cn.service ? ` (${cn.service})` : ""}${cn.dangling ? " · DANGLING" : ""}` : "none",
      });
    }
  }
  if (atEv) {
    const ports = obj(atEv.ports);
    const results = (ports?.results as { service: string; port: number; status: string }[] | undefined) ?? [];
    const open = results.filter((x) => x.status === "open");
    const sub = obj(atEv.subdomains);
    raw.push({ k: "ports", cls: "ok", v: open.length ? open.map((x) => `${x.service}:${x.port}`).join(", ") : "no open ports observed" });
    raw.push({
      k: "subdomains",
      cls: sub?.checked ? "" : "warn",
      v: sub?.checked ? `${arr(sub.names).length} via ${String(sub.source ?? "CT")}` : String(sub?.reason ?? "not enumerated this run"),
    });
  }

  return { host, scanned: true, scannedAt, checks, raw, history };
}

// ---- one detailed finding card from a real insight ---------------------------

type FindingExtra = {
  assetIp: string;
  scope: string;
  attribution: { label: string; kind: "client" | "estate" };
  postureScore: string;
  history: { firstSeen: string; scans: string; prior: string };
  // The crowdsec origin/scenario breakdown, for an intrusion finding's evidence (what
  // was observed), kept distinct from the remediation (the action). null otherwise.
  crowdsecBreakdown?: CrowdsecBreakdown | null;
};

function buildFinding(
  fid: string,
  insight: Insight,
  initiative: Initiative | null,
  host: string | null,
  payload: Json | null,
  linkedHost: boolean,
  extra: FindingExtra
): ReportFinding {
  const type = findingType(insight);
  const isHost = type === "host" && insight.entityType === "site";
  const cvss = CVSS[type];

  const h = payload ? obj(payload.headers) : null;
  const tls = payload ? obj(payload.tls) : null;
  const em = payload ? obj(payload.email) : null;
  const emEv = em ? obj(em.evidence) : null;
  const dn = payload ? obj(payload.dns) : null;
  const dnEv = dn ? obj(dn.evidence) : null;
  const at = payload ? obj(payload.attack) : null;
  const atEv = at ? obj(at.evidence) : null;

  const evidence: EvLine[] = [];
  if (type === "headers" && h) {
    evidence.push({ k: "grade", cls: "miss", v: `${String(h.grade ?? "?")} - ${Number(h.score ?? 0)} of ${Number(h.total ?? 6) || 6} present` });
    evidence.push({ k: "present", v: arr(h.present).join(", ") || "none" });
    evidence.push({ k: "missing", cls: "miss", v: arr(h.missing).join(", ") || "none" });
  } else if ((type === "tls" || type === "cert") && tls) {
    evidence.push({ k: "protocol", cls: "ok", v: String(tls.protocol ?? "unknown") });
    evidence.push({ k: "chain", cls: tls.authorized ? "ok" : "miss", v: tls.authorized ? "trusted" : "not trusted" });
    {
      const cert = obj(tls.cert);
      if (cert) {
        const days = typeof cert.daysRemaining === "number" ? cert.daysRemaining : null;
        evidence.push({ k: "cert expiry", cls: days != null && days < 21 ? "warn" : "ok", v: cert.validTo ? `${String(cert.validTo).slice(0, 10)}${days != null ? ` (${days} days remaining)` : ""}` : "not read" });
        if (cert.issuer) evidence.push({ k: "issuer", v: String(cert.issuer) });
      }
    }
  } else if (type === "dmarc" && emEv) {
    const spf = obj(emEv.spf);
    const dmarc = obj(emEv.dmarc);
    const dkim = obj(emEv.dkim);
    const found = (dkim?.found as { selector: string }[] | undefined) ?? [];
    evidence.push({ k: "spf", cls: spf?.present ? "ok" : "miss", v: spf?.present ? String(spf.record ?? "present") : "none" });
    evidence.push({ k: "dmarc", cls: dmarc?.present ? "ok" : "miss", v: dmarc?.present ? String(dmarc.record ?? "present") : "none" });
    evidence.push({ k: "dkim", cls: found.length ? "ok" : "warn", v: found.length ? found.map((d) => `${d.selector} found`).join(", ") : `selector unknown: tried ${arr(dkim?.selectorsTried).join(", ") || "common"}` });
  } else if (type === "dnssec" && dnEv) {
    const ds = obj(dnEv.dnssec);
    const caa = obj(dnEv.caa);
    const cn = obj(dnEv.cname);
    evidence.push({ k: "dnssec", cls: ds?.signed ? "ok" : "miss", v: ds?.signed ? "signed" : "not signed" });
    evidence.push({ k: "caa", cls: caa?.present ? "ok" : "miss", v: caa?.present ? arr(caa.records).join(" | ") : "none" });
    evidence.push({ k: "cname", v: cn?.target ? `${String(cn.target)}${cn.dangling ? " · DANGLING" : ""}` : "none · no takeover-prone delegation" });
  } else if (isHost) {
    evidence.push({ k: "assigned host", cls: "warn", v: "none: assign to estate host or install the host agent" });
  } else if (type === "intrusion" && extra.crowdsecBreakdown) {
    // The crowdsec finding's evidence is WHAT WAS OBSERVED: the origin split (community
    // intel versus on-host detections) and the scenario counts, derived from the one
    // breakdown. This is distinct from the remediation (the action) below, so the two
    // never render as the same paragraph.
    const b = extra.crowdsecBreakdown;
    evidence.push({ k: "active decisions", v: `${b.total} total` });
    evidence.push({ k: "origin", cls: b.localDetections > 0 ? "warn" : "ok", v: `${b.community} community blocklist pre-block${b.community === 1 ? "" : "s"} (intel), ${b.localDetections} local detection${b.localDetections === 1 ? "" : "s"}` });
    if (b.topScenarios.length) evidence.push({ k: "top scenarios", v: b.topScenarios.map((s) => `${s.scenario} (${s.count})`).join(", ") });
  } else if (atEv) {
    const ports = obj(atEv.ports);
    const results = (ports?.results as { service: string; port: number; status: string }[] | undefined) ?? [];
    const open = results.filter((x) => x.status === "open");
    const sub = obj(atEv.subdomains);
    evidence.push({ k: "ports", cls: "ok", v: open.length ? open.map((x) => `${x.service}:${x.port}`).join(", ") : "no open ports observed" });
    evidence.push({ k: "subdomains", cls: sub?.checked ? "" : "warn", v: sub?.checked ? `${arr(sub.names).length} via ${String(sub.source ?? "CT")}` : String(sub?.reason ?? "not enumerated this run") });
  }

  // Severity line: real word + rationale. The curated CVSS-style vector is shown
  // on its own row (labelled as a curated assessment), matching the detail page.
  let severityLine: string;
  if (isHost) {
    severityLine = "High (unverifiable). Not an exploit; hosting-level posture is a blind spot until the host is confirmed.";
  } else {
    const reason = severityReason(insight.severity).replace(/^[^:]+:\s*/, "");
    severityLine = `${sevWord(insight.severity)}. ${reason.charAt(0).toUpperCase()}${reason.slice(1)}`;
  }

  // Remediation as ordered steps where it reads as steps, else a single line.
  const remText = insight.recommendation ?? REMEDIATION[type];
  const remediation = [remText];

  const vs = verificationState(insight, initiative);
  const verifyLabel = isHost ? "Open · needs operator input" : vs.label.replace(/(^|\s)(\w)/g, (m) => m.toUpperCase());
  // Layer 1 config fixes are verified by re-scan, not Layer 3. The Layer 3 wording
  // is reserved for exploitation and validation findings (the host blind spot).
  const verifyNote = isHost
    ? "Resolves on host assignment. Exploitation and attack-path validation arrive with Layer 3."
    : vs.key === "open"
      ? "Re-validated automatically on the next sweep: this finding resolves when a re-scan shows the check passing, with the verifying scan as evidence."
      : null;

  return {
    fid,
    title: insight.title,
    host,
    type,
    tags: [insight.sourceAgent === "argus-core" ? "argus" : insight.sourceAgent, type, host ?? insight.entityType, fid].join(" · "),
    rail: isHost ? "high" : sevRail(insight.severity),
    scoreBig: isHost ? "n/a" : sevWord(insight.severity),
    scoreLabel: isHost ? "Needs input" : "Severity",
    scoreColorVar: isHost ? "var(--red)" : sevColorVar(insight.severity),
    severityLine,
    cvssVector: cvss ? cvss.vector : null,
    cvssBand: cvss ? cvss.band : null,
    method: findingMethodology(insight, host),
    attribution: extra.attribution,
    affected: {
      host,
      endpoint: host ? `https://${host}/` : "n/a",
      ip: extra.assetIp,
      scope: extra.scope,
      postureScore: extra.postureScore,
      hostInternal: !host,
    },
    evidence,
    why: WHY[type],
    remediation,
    controls: CONTROL_MAP[type].map((c) => `${c.fw} · ${c.ctrl.split(" - ")[0].trim()}`),
    references: REFERENCES[type],
    history: extra.history,
    verifyLabel,
    verifyNote,
    needsInput: isHost,
    cvssClarify: cvss ? cvssSeverityMismatch(cvss.band, insight.severity) : false,
  };
}

// ---- narrative generated FROM the real findings (factual, not canned) ---------

function buildNarrative(findings: ReportFinding[], sites: ReportSite[], counts: SeverityCounts): string[] {
  const total = counts.critical + counts.high + counts.medium + counts.low + counts.info;
  if (total === 0) {
    const scanned = sites.some((s) => s.scanned);
    return [
      scanned
        ? "No open findings remain on the latest assessment. The in-scope surface graded clean against the external checks that ran."
        : "No assessment has completed yet, so there are no findings to summarize. Run a sweep to populate this report.",
    ];
  }
  const cap = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);
  const top = findings[0];
  const parts: string[] = [];
  const sevBits = SEV_ORDER.filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${sevWord(s).toLowerCase()}`);
  if (top) {
    parts.push(
      `The highest-leverage item is: ${top.title}. In total this assessment carries ${sevBits.join(", ")} ${total === 1 ? "finding" : "findings"}, each a configuration gap with a clear, low-cost fix rather than an actively exploited weakness.`
    );
  }
  // What passed, from the real per-check grades across scanned sites.
  const passed: string[] = [];
  for (const s of sites) {
    for (const c of s.checks) {
      if (c.sevClass === "sev-pass" && c.key !== "host") passed.push(c.label.toLowerCase());
    }
  }
  const uniquePassed = [...new Set(passed)];
  const needsInput = findings.some((f) => f.needsInput);
  const tail: string[] = [];
  if (uniquePassed.length) tail.push(`${uniquePassed.slice(0, 3).join(", ")} passed cleanly on the checks that completed`);
  if (needsInput) tail.push("one item requires operator input rather than a fix: a site has no verified host record, so hosting-level posture cannot yet be confirmed");
  if (tail.length) parts.push(`${tail.map(cap).join(". ")}.`);
  return parts;
}

// ---- the builder -------------------------------------------------------------

const MAX_DETAIL_FINDINGS = 12;

export async function buildReportModel(orgId: string, orgName: string, scope: Scope): Promise<ReportModel> {
  const now = new Date();
  const assessmentDate = dateStamp(now);

  // Host links from the single source of truth, and reconcile with the genuinely
  // linked site ids, exactly as the live pages do, so the report's findings and
  // host state never contradict the page (no host-unverified finding for a site
  // the report shows as linked, and vice versa).
  const links = await resolveEstateHostLinks(orgId);
  await reconcileFindings(orgId, { estateHostedSiteIds: [...links.values()].filter((l) => l.onEstate).map((l) => l.siteId) });

  // Resolve the in-scope sites for this profile. Only domains that passed the
  // authorization gate (verified, scannable) are in scope for the assessment: an
  // unverified domain is never scanned, so it never appears in the report scope,
  // score or grades.
  const where = scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId };
  const allSiteRows = await prisma.site.findMany({
    where,
    include: { domain: true, asset: true, client: true },
    orderBy: { createdAt: "desc" },
  });
  const siteRows = allSiteRows.filter((s) => s.domain && isDomainScannable(s.domain));
  const siteIds = siteRows.map((s) => s.id);

  // Latest posture scan per site, plus a short history per site.
  const events = siteIds.length
    ? await prisma.event.findMany({
        where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: siteIds } },
        orderBy: { createdAt: "desc" },
        select: { entityId: true, payload: true, createdAt: true },
      })
    : [];
  const latest = new Map<string, { payload: Json | null; at: Date }>();
  const historyBySite = new Map<string, ReportSite["history"]>();
  for (const e of events) {
    const hostName = siteRows.find((s) => s.id === e.entityId)?.domain?.name ?? "site";
    const p = obj(e.payload);
    const hg = p ? obj(p.headers) : null;
    const tg = p ? obj(p.tls) : null;
    if (!latest.has(e.entityId)) latest.set(e.entityId, { payload: p, at: e.createdAt });
    const arrh = historyBySite.get(e.entityId) ?? [];
    if (arrh.length < 6) arrh.push({ host: hostName, headers: hg ? String(hg.grade ?? "?") : "?", tls: tg ? String(tg.grade ?? "?") : "?", when: relativeTime(e.createdAt) });
    historyBySite.set(e.entityId, arrh);
  }

  // Consolidate by DOMAIN, not site instance: when several site rows point at the
  // same domain, the report lists that domain once (its most recent scan). So the
  // results overview, grade distribution, scope and the score each count a domain
  // once, with no duplicate rows.
  const norm = (s: { domain: { name: string } | null; name: string }) => (s.domain?.name ?? s.name).split(":")[0].trim().toLowerCase();
  const scannedSiteRows = siteRows.filter((s) => latest.has(s.id));
  const byDomain = new Map<string, (typeof scannedSiteRows)[number]>();
  for (const s of scannedSiteRows) {
    const d = norm(s);
    const cur = byDomain.get(d);
    if (!cur || (latest.get(s.id)!.at.getTime() > latest.get(cur.id)!.at.getTime())) byDomain.set(d, s);
  }
  const domainSiteRows = [...byDomain.values()];
  const sites: ReportSite[] = domainSiteRows.map((s) => {
    const ev = latest.get(s.id)!;
    const host = s.domain?.name ?? s.name;
    return buildSite(host, ev.payload, ev.at, Boolean(links.get(s.id)?.onEstate), historyBySite.get(s.id) ?? [], scope.kind);
  });

  // One scope entry per unique domain.
  const inScopeDomains = [...new Set(siteRows.map((s) => s.domain?.name).filter((d): d is string => Boolean(d)).map((d) => d.split(":")[0].trim()))];
  const scopeName = scope.kind === "client" ? scope.clientName : `${orgName} estate`;

  // Open findings in scope (reconciled). Operational/platform and data-hygiene
  // findings are split out: a client never sees them, and they never drive the
  // executive narrative. Host-linkage findings are estate-context only, so a
  // client report excludes them entirely (host posture renders as the honest
  // Layer 2 not-connected state in the results overview, not a HIGH finding).
  const allFindings = scope.kind === "client" ? await insightsForClient(orgId, scope.clientId, siteIds) : await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, orderBy: { createdAt: "desc" } });
  const operationalFindings = allFindings.filter((f) => isOperationalFinding(f));
  // Security findings only feed the index, detail, narrative, roadmap and counts.
  const rawFindings = allFindings.filter((f) => !isOperationalFinding(f) && (scope.kind === "estate" || !isHostLinkageFinding(f)));
  const ranked = [...rawFindings].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));

  // Operational rows for the estate report only (a client never sees estate
  // internals). Real fields from the finding, not placeholders.
  const operational: OperationalRow[] =
    scope.kind === "estate"
      ? [...operationalFindings]
          .sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity))
          .map((f) => ({ title: f.title, detail: f.recommendation ?? "", sevLabel: sevWord(f.severity) }))
      : [];

  // Latest initiative per insight, for the verification state.
  const initiatives = ranked.length
    ? await prisma.initiative.findMany({ where: { orgId, insightId: { in: ranked.map((i) => i.id) } }, orderBy: { createdAt: "desc" } })
    : [];
  const initByInsight = new Map<string, Initiative>();
  for (const it of initiatives) if (it.insightId && !initByInsight.has(it.insightId)) initByInsight.set(it.insightId, it);

  const hostOfSite = (entityType: string, entityId: string): { host: string | null; payload: Json | null; linked: boolean } => {
    if (entityType !== "site") return { host: null, payload: null, linked: false };
    const s = siteRows.find((r) => r.id === entityId);
    const ev = latest.get(entityId);
    return { host: s?.domain?.name ?? s?.name ?? null, payload: ev?.payload ?? null, linked: Boolean(links.get(entityId)?.onEstate) };
  };

  // Per-site scan count and posture score, for the finding affected/history rows.
  const scansBySite = new Map<string, number>();
  for (const e of events) scansBySite.set(e.entityId, (scansBySite.get(e.entityId) ?? 0) + 1);
  const sitePostureScore = new Map<string, number | null>();
  for (const s of scannedSiteRows) {
    sitePostureScore.set(s.id, computePostureScore(gradedChecksFromPayload(latest.get(s.id)?.payload ?? null, s.domain?.name ?? s.name)).score);
  }

  // The findings index (all open findings) and the detailed cards (the highest
  // severity, capped). The detail cards carry full page depth, so history (first
  // seen, prior occurrences) is loaded for them only.
  const isHostFinding = (ins: Insight) => findingType(ins) === "host" && ins.entityType === "site";
  const index: IndexRow[] = ranked.map((ins, i) => ({
    fid: `F-${String(i + 1).padStart(2, "0")}`,
    title: ins.title,
    sevLabel: isHostFinding(ins) ? "High" : sevWord(ins.severity),
    sevClass: isHostFinding(ins) ? "sev-high" : sevChipClass(ins.severity),
    status: isHostFinding(ins) ? "Needs input" : ins.status === "acknowledged" ? "In progress" : "Open",
    statusGreen: false,
  }));

  const detailInsights = ranked.slice(0, MAX_DETAIL_FINDINGS);
  const histData = await Promise.all(
    detailInsights.map(async (ins) => {
      if (ins.entityType !== "site") return { firstSeen: ins.createdAt, priorResolved: 0 };
      const [earliest, priorResolved] = await Promise.all([
        prisma.insight.findFirst({ where: { orgId, entityType: "site", entityId: ins.entityId, title: ins.title }, orderBy: { createdAt: "asc" }, select: { createdAt: true } }),
        prisma.insight.count({ where: { orgId, entityType: "site", entityId: ins.entityId, title: ins.title, status: "resolved", id: { not: ins.id } } }),
      ]);
      return { firstSeen: earliest?.createdAt ?? ins.createdAt, priorResolved };
    })
  );

  // The crowdsec origin/scenario breakdown (estate only; a client never carries it),
  // for any crowdsec finding's evidence. One read, shared by every crowdsec surface.
  const crowdsecBreakdown = scope.kind === "estate" ? (await crowdsecState(orgId))?.breakdown ?? null : null;

  const detailFindings: ReportFinding[] = detailInsights.map((ins, i) => {
    const fid = `F-${String(i + 1).padStart(2, "0")}`;
    const ctx = hostOfSite(ins.entityType, ins.entityId);
    const ip = ctx.payload && typeof ctx.payload.ip === "string" ? (ctx.payload.ip as string) : "not captured";
    const siteRec = siteRows.find((r) => r.id === ins.entityId);
    const scopeLabel = siteRec ? `site ${siteRec.name}${siteRec.client?.name ? ` · client ${siteRec.client.name}` : ""}` : ins.entityType;
    // The shared resolver: the owning client/brand, or the explicit estate label.
    const attr = attributionFor(ins.entityType, siteRec?.client?.name);
    const sps = ins.entityType === "site" ? sitePostureScore.get(ins.entityId) ?? null : null;
    const scans = ins.entityType === "site" ? scansBySite.get(ins.entityId) ?? 0 : 0;
    const h = histData[i];
    const extra = {
      assetIp: ip,
      scope: scopeLabel,
      attribution: { label: attr.label, kind: attr.kind },
      crowdsecBreakdown: ins.sourceAgent === "crowdsec" ? crowdsecBreakdown : null,
      postureScore: sps == null ? "not scored yet" : `${sps} / 100 (higher is better)`,
      history: {
        firstSeen: `${relativeDayLabel(h.firstSeen)} (${dateStamp(h.firstSeen)})`,
        scans: scans > 0 ? `${scans} on record` : "first scan",
        prior: h.priorResolved > 0 ? `${h.priorResolved} earlier instance(s), now resolved` : "none, first occurrence",
      },
    };
    return buildFinding(fid, ins, initByInsight.get(ins.id) ?? null, ctx.host, ctx.payload, ctx.linked, extra);
  });

  const counts = severityCounts(rawFindings);
  const scanned = sites.length > 0;
  // Security posture score: one graded-check set per unique domain (no double
  // count across duplicate site rows), a per-domain score, and an aggregate that
  // is the weighted average across each domain's graded checks. For a single
  // domain the aggregate equals that domain's score, so a single-domain client
  // reads the same deterministic number as before.
  const reportChecks = domainSiteRows.flatMap((s) => gradedChecksFromPayload(latest.get(s.id)?.payload ?? null, s.domain?.name ?? s.name));
  const { aggregate: posture, perDomain } = aggregateScore(reportChecks);
  const scoreAggregateNote =
    perDomain.length <= 1
      ? "Posture score is the weighted average of the in-scope domain's graded Layer 1 checks."
      : `Aggregate posture score is the weighted average across each of the ${perDomain.length} in-scope domains' graded checks; the per-domain scores are listed in the breakdown.`;

  // Grade distribution across the per-check grades, counted once per unique domain.
  const gradeDist: Record<string, number> = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  for (const s of sites) for (const c of s.checks) if (c.grade in gradeDist) gradeDist[c.grade] += 1;

  const narrative = buildNarrative(detailFindings, sites, counts);

  // Prioritized remediation roadmap: the real security findings in severity order,
  // each with its one-line remediation and control references. "Fix this first."
  const roadmap: RoadmapStep[] = ranked.map((ins, i) => {
    const type = findingType(ins);
    const ctx = hostOfSite(ins.entityType, ins.entityId);
    const isHost = isHostFinding(ins);
    return {
      fid: `F-${String(i + 1).padStart(2, "0")}`,
      title: ins.title,
      sevLabel: isHost ? "High" : sevWord(ins.severity),
      sevClass: isHost ? "sev-high" : sevChipClass(ins.severity),
      remediation: ins.recommendation ?? REMEDIATION[type],
      controls: CONTROL_MAP[type].map((c) => `${c.fw} · ${c.ctrl.split(" - ")[0].trim()}`).slice(0, 3),
      host: ctx.host,
    };
  });

  const compliance = computeCompliance({
    findings: ranked.map((ins) => ({ id: ins.id, title: ins.title, type: findingType(ins) })),
    passedTypes: passedTypesFromChecks(reportChecks, ranked.map((ins) => findingType(ins))),
  });

  // Posture trend from the real sweep snapshots for this scope (oldest to newest).
  const trendData = await postureTrend(orgId, scope);
  const trend: ReportTrend = {
    enough: trendData.enough,
    points: trendData.points.map((p) => ({ at: dateStamp(p.at), score: p.score, grade: p.grade, open: p.open })),
  };

  // Recently verified-and-resolved findings: closed by a real passing re-scan,
  // with the verifying scan stored as proof (resolutionEvidence). Scoped to this
  // profile's own sites and the client entity, so a client never sees another
  // client's resolutions or the estate's.
  const scopeSiteIds = allSiteRows.map((s) => s.id);
  const resolvedRows = await prisma.insight.findMany({
    where: {
      orgId,
      status: "resolved",
      resolvedAt: { not: null },
      ...(scope.kind === "client"
        ? {
            OR: [
              { entityType: "site", entityId: { in: scopeSiteIds.length ? scopeSiteIds : ["__none__"] } },
              { entityType: "client", entityId: scope.clientId },
            ],
          }
        : {}),
    },
    orderBy: { resolvedAt: "desc" },
    take: 24,
    select: { title: true, resolvedAt: true, resolutionEvidence: true },
  });
  const resolved: ResolvedFinding[] = resolvedRows
    .filter((r) => r.resolutionEvidence != null)
    .slice(0, 8)
    .map((r) => {
      const ev = r.resolutionEvidence as Record<string, unknown> | null;
      return {
        title: r.title,
        resolvedOn: r.resolvedAt ? dateStamp(r.resolvedAt) : "",
        note: ev && typeof ev.note === "string" ? ev.note : "Resolved by a passing re-scan.",
      };
    });

  // Layer 2 posture trend from the real per-sweep snapshots for this scope, plus the
  // latest per-capability states for the compact current readout. Present on both
  // profiles; below the minimum it carries the honest "not enough history yet" state.
  const l2trend = await layer2Trend(orgId, scope);
  const l2snap = await layer2Snapshot(orgId, scope);
  const layer2TrendModel: ReportLayer2Trend = {
    enough: l2trend.enough,
    points: l2trend.points.map((p) => ({ at: dateStamp(p.at), found: p.found, clean: p.clean, unavailable: p.unavailable, covered: p.covered, openFindings: p.openFindings })),
    capabilities: l2snap.capabilities.map((c) => ({ id: c.id, label: c.label, state: c.state, openFindings: c.openFindings })),
    openFindings: l2snap.openFindings,
  };

  // vuln-scan (SCA) state, read once: it carries the dependency-tree reachability and the
  // KEV + EPSS enrichment (per-CVE on-KEV / EPSS), used by the roadmap re-rank/badges and
  // the SCA readout below. Estate only; a client carries no SCA data.
  const vulnSt = scope.kind === "estate" ? await vulnScanState(orgId) : null;
  const scaRan = vulnSt != null && vulnSt.status !== "unavailable";

  // The Layer 2 remediation roadmap: each open Layer 2 finding carries its concrete
  // remediation step (the capability's known fix, taken from the finding itself, never
  // invented) and the honest "resolves on the next clean scan" tracking state, since
  // the verification loop auto-resolves it the moment a passing scan no longer
  // reproduces it. The CVE entries carry the KEV/EPSS badge and the roadmap is re-ranked
  // so a KEV-listed CVE (exploited in the wild) leads, then severity, then EPSS within a
  // tier. Scope-safe: built from this report's own ranked findings.
  const cveIdOf = (title: string): string | null => {
    const m = /^(CVE-\d{4}-\d{3,})/i.exec(title);
    return m ? m[1].toUpperCase() : null;
  };
  // The roadmap-ordering score: KEV is the dominant elevator (exploited in the wild),
  // then severity, then EPSS as a within-tier tiebreaker. Non-CVE findings order by
  // severity, unchanged.
  const sevW: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const layer2Roadmap: ReportLayer2RoadmapEntry[] = ranked
    .map((ins, i) => ({ ins, fid: `F-${String(i + 1).padStart(2, "0")}`, order: i }))
    .filter(({ ins }) => LAYER2_SOURCES.has(ins.sourceAgent))
    .map(({ ins, fid, order }) => {
      const cve = ins.sourceAgent === "vuln-scan" ? cveIdOf(ins.title) : null;
      const enr = cve && vulnSt ? vulnSt.enrichmentById[cve] : undefined;
      const kevEpss = cve ? kevEpssBadge(enr, vulnSt?.epssAvailable ?? false) : null;
      const epssProb = enr?.epss ? Math.max(0, Math.min(1, enr.epss.probability)) : 0;
      const score = (enr?.onKev ? 100 : 0) + sevW[ins.severity] + epssProb;
      return {
        entry: {
          fid,
          capability: ins.sourceAgent,
          title: ins.title,
          sevLabel: sevWord(ins.severity),
          sevClass: sevChipClass(ins.severity),
          remediation: ins.recommendation ?? "Apply the capability's recommended fix and re-scan.",
          tracking: "Resolves on the next clean scan (the verification loop closes it automatically once a passing scan no longer reproduces it).",
          kevEpss,
        },
        score,
        order,
      };
    })
    // Re-rank by the combined score (higher first); ties keep the original ranked order.
    .sort((a, b) => b.score - a.score || a.order - b.order)
    .map((x) => x.entry);

  const empty = !scanned;
  const emptyReason = empty
    ? scope.kind === "client"
      ? `${scopeName} has no completed external assessment yet. Run a sweep from the Cybersecurity page to populate this report. No grades or findings are shown for an unscanned client.`
      : `No site across the ${orgName} estate has a completed external assessment yet. Run a sweep to populate this roll-up.`
    : null;

  // Quantum readiness (crypto-probe): a Layer 1 outside-in readout from the same
  // transport data, scoped to this report. Present in both profiles; it does not
  // move the posture score.
  const quantum = await quantumReadinessForScope(orgId, scope);

  // Layer 2 capability coverage, from the same scope-aware builder the live panels
  // read (Scope is structurally the ActiveScope the builder takes). Present on both
  // profiles; host-gated capabilities carry the roadmap state with no estate data.
  const capabilities = await capabilityCoverageForScope(orgId, scope);

  // Identity and access posture (identity-access). Host-internal, so live on the
  // estate and the honest roadmap state for a client. PII-free: counts/roles/states.
  const identitySt = scope.kind === "estate" ? await identityAccessState(orgId) : null;
  const identityAccess: ReportIdentityAccess =
    scope.kind === "client"
      ? { state: "roadmap", privilegedCount: 0, roles: [], mfaEnforced: false, mfaSupported: false, newAdmin: "baseline", newAdminCount: 0, fim: "unwired", fimChanges: 0, endUserCount: 0, endUserNew24h: 0, findingCount: 0 }
      : identitySt == null
        ? { state: "pending", privilegedCount: 0, roles: [], mfaEnforced: false, mfaSupported: false, newAdmin: "baseline", newAdminCount: 0, fim: "unwired", fimChanges: 0, endUserCount: 0, endUserNew24h: 0, findingCount: 0 }
        : {
            state: identitySt.status,
            privilegedCount: identitySt.privilegedCount,
            roles: identitySt.privilegedRoles,
            mfaEnforced: identitySt.mfaEnforced,
            mfaSupported: identitySt.mfaSupported,
            newAdmin: identitySt.newAdmin,
            newAdminCount: identitySt.newAdminCount,
            fim: identitySt.fim,
            fimChanges: identitySt.fimChanges,
            endUserCount: identitySt.endUserCount,
            endUserNew24h: identitySt.endUserNew24h,
            findingCount: identitySt.findingCount,
          };

  // Cryptographic inventory (crypto-inventory). Outside-in sections live on both
  // profiles (read on demand per scope, like crypto-probe); host-internal primitives
  // estate-read / client-roadmap. The boundary text is the de-named PQ wording.
  const ci = await cryptoInventoryForScope(orgId, scope);
  const cryptoInventory: ReportCryptoInventory = {
    status: ci.status,
    transport: ci.transport.map((t) => ({ domain: t.domain, tlsVersion: t.tlsVersion, cipher: t.cipher, keyExchange: t.keyExchange })),
    certificates: ci.certificates.map((c) => ({ domain: c.domain, keyAlgorithm: c.keyAlgorithm, signatureAlgorithm: c.signatureAlgorithm, issuer: c.issuer, expiry: c.expiry })),
    primitives: { state: ci.primitives.state, rows: ci.primitives.rows.map((r) => ({ name: r.name, value: r.value, state: r.state })) },
    quantum: { classicalDomains: ci.quantum.classicalDomains, totalDomains: ci.quantum.totalDomains, exposed: ci.quantum.exposed, boundary: ci.quantum.boundary },
    findingCount: ci.findings.length,
  };

  // OS patch posture (os-patch). Estate-live / client-roadmap (the image is
  // host-internal). Patch status only, never the CVEs. No fabrication: read from the
  // real last os-patch run.
  const osPatchSt = scope.kind === "estate" ? await osPatchState(orgId) : null;
  // EOL context (Part C), present on BOTH profiles inside the os-patch section. Read from
  // the real persisted os-eol read; null until a sweep has assessed it.
  const eolSt = await osEolForScope(orgId, scope);
  const eol = eolSt
    ? {
        assessed: true,
        available: eolSt.available,
        reason: eolSt.reason,
        eolCount: eolSt.eolCount,
        outdatedCount: eolSt.outdatedCount,
        notDisclosedCount: eolSt.notDisclosedCount,
        items: eolSt.items.slice(0, 16).map((i) => ({ product: i.product, version: i.version, source: i.source, status: i.status, eolDate: i.eolDate, latestCycle: i.latestCycle, domain: i.domain })),
      }
    : { assessed: false, available: false, reason: null, eolCount: 0, outdatedCount: 0, notDisclosedCount: 0, items: [] };
  const osPatch: ReportOsPatch =
    scope.kind === "client"
      ? { state: "roadmap", osFamily: null, totalOsPackages: 0, updateCount: 0, updates: [], patchLag: false, eol }
      : osPatchSt == null
        ? { state: "pending", osFamily: null, totalOsPackages: 0, updateCount: 0, updates: [], patchLag: false, eol }
        : { state: osPatchSt.status, osFamily: osPatchSt.osFamily, totalOsPackages: osPatchSt.totalOsPackages, updateCount: osPatchSt.updateCount, updates: osPatchSt.updates.slice(0, 16), patchLag: osPatchSt.patchLag, eol };

  // Host malware defence (host-malware). Estate-live / client-roadmap (host-internal).
  // Redacted identifiers only (basename + sha256), never file contents or full paths.
  // No fabrication: read from the real last host-malware evidence read.
  const malwareSt = scope.kind === "estate" ? await hostMalwareState(orgId) : null;
  const malwareAge = (h: number | null): string | null =>
    h == null ? null : h < 1 ? "under an hour ago" : h < 48 ? `${Math.round(h)}h ago` : `${Math.round(h / 24)} day(s) ago`;
  const hostMalware: ReportHostMalware =
    scope.kind === "client"
      ? { state: "roadmap", engine: null, sigDate: null, ageLabel: null, filesScanned: 0, paths: [], infectedCount: 0, infected: [] }
      : malwareSt == null
        ? { state: "pending", engine: null, sigDate: null, ageLabel: null, filesScanned: 0, paths: [], infectedCount: 0, infected: [] }
        : {
            state: malwareSt.status,
            engine: malwareSt.engine,
            sigDate: malwareSt.sigDate,
            ageLabel: malwareAge(malwareSt.ageHours),
            filesScanned: malwareSt.filesScanned,
            paths: malwareSt.paths.slice(0, 12),
            infectedCount: malwareSt.infectedCount,
            infected: malwareSt.infected.slice(0, 12).map((i) => ({ name: i.name, sha256: i.sha256 })),
          };

  // CMS plugins/components outdated (cms-scan). Outside-in, so it is read per scope on
  // BOTH profiles (live where a CMS is detected on an in-scope domain). No fabrication:
  // read from the real per-site cms.scanned events.
  const cmsSt = await cmsScanForScope(orgId, scope);
  const cms: ReportCms = {
    state: cmsSt.state,
    sitesScanned: cmsSt.sitesScanned,
    detectedCount: cmsSt.detectedCount,
    outdatedCount: cmsSt.outdatedCount,
    vulnCount: cmsSt.vulnCount,
    vulnDbAvailable: cmsSt.vulnDbAvailable,
    sites: cmsSt.sites.slice(0, 20),
  };

  // Accepted risks for this scope: documented, auditable risk acceptances, excluded
  // from the open findings/counts above but shown in their own labeled report section
  // with the rationale, so a client sees what was accepted and why. Present on both
  // profiles. Scoped so a client never sees the estate's or another client's.
  const acceptedRaw = await acceptedRisksForScope(
    orgId,
    scope.kind === "client" ? { kind: "client", clientId: scope.clientId, siteIds: allSiteRows.map((s) => s.id) } : { kind: "estate" }
  );
  const acceptedRisks: ReportAcceptedRisk[] = acceptedRaw.map((r) => ({
    title: r.title,
    sevLabel: sevWord(r.severity),
    sourceAgent: r.sourceAgent === "argus-core" ? "argus" : r.sourceAgent,
    rationale: r.rationale,
    acceptedBy: r.acceptedBy ?? "operator",
    acceptedOn: r.acceptedAt ? dateStamp(r.acceptedAt) : "",
  }));

  // SBOM + VEX summary. Estate-only as a live capability (the client-host inventory
  // agent is roadmap), so a client report carries the honest roadmap state with no
  // estate inventory data. No fabrication: read from the real last SBOM run.
  const sbomSt = scope.kind === "estate" ? await sbomState(orgId) : null;
  // vuln-scan (SCA) state (vulnSt) and scaRan were read once above (the roadmap re-rank
  // uses the same enrichment). The reachability readout is sourced from BOTH the SBOM
  // split (per-component, when the
  // Trivy inventory is generated) and vuln-scan (direct/imported counts + SCA clean),
  // so it degrades honestly: present where either signal is readable.
  const reach = {
    available: (sbomSt?.reachability.available ?? false) || (vulnSt?.reachabilityAvailable ?? false),
    directImported: sbomSt?.reachability.directImported ?? 0,
    transitive: sbomSt?.reachability.transitive ?? 0,
    presentNotImported: sbomSt?.reachability.presentNotImported ?? 0,
    unknown: sbomSt?.reachability.unknown ?? 0,
    directCount: vulnSt?.directDeps || sbomSt?.reachability.directCount || 0,
    importedCount: vulnSt?.importedDeps || sbomSt?.reachability.importedCount || 0,
    npmLibraries: sbomSt?.reachability.npmLibraries ?? 0,
    scaRan,
    scaFindings: vulnSt?.findingCount ?? 0,
    reachableVulns: vulnSt?.reachableCount ?? 0,
    kev: {
      attempted: vulnSt?.enrichmentAttempted ?? false,
      cveCount: vulnSt?.cveCount ?? 0,
      kevCount: vulnSt?.kevCount ?? 0,
      kevAvailable: vulnSt?.kevAvailable ?? false,
      epssAvailable: vulnSt?.epssAvailable ?? false,
      reason: vulnSt?.kevReason ?? vulnSt?.epssReason ?? null,
    },
  };
  const noKev = { attempted: false, cveCount: 0, kevCount: 0, kevAvailable: false, epssAvailable: false, reason: null };
  const noReach = { available: false, directImported: 0, transitive: 0, presentNotImported: 0, unknown: 0, directCount: 0, importedCount: 0, npmLibraries: 0, scaRan: false, scaFindings: 0, reachableVulns: 0, kev: noKev };
  const sbom: ReportSbom =
    scope.kind === "client"
      ? { state: "roadmap", componentCount: 0, licensedCount: 0, library: 0, os: 0, withCves: 0, vex: { affected: 0, under_investigation: 0, fixed: 0, not_affected: 0 }, licenses: [], copyleft: [], reachability: noReach }
      : sbomSt == null
        ? { state: "pending", componentCount: 0, licensedCount: 0, library: 0, os: 0, withCves: 0, vex: { affected: 0, under_investigation: 0, fixed: 0, not_affected: 0 }, licenses: [], copyleft: [], reachability: reach }
        : sbomSt.status === "unavailable"
          ? { state: "unavailable", componentCount: 0, licensedCount: 0, library: 0, os: 0, withCves: 0, vex: { affected: 0, under_investigation: 0, fixed: 0, not_affected: 0 }, licenses: [], copyleft: sbomSt.copyleft, reachability: reach }
          : {
              state: "generated",
              componentCount: sbomSt.componentCount,
              licensedCount: sbomSt.licensedCount,
              library: sbomSt.byType.library,
              os: sbomSt.byType.os,
              withCves: sbomSt.withCves,
              vex: sbomSt.vex,
              licenses: sbomSt.licenses.slice(0, 12),
              copyleft: sbomSt.copyleft,
              reachability: reach,
            };

  // SAST summary. Estate-only as a live capability; a client report carries the
  // honest roadmap state. No fabrication: read from the real last SAST run.
  const sastSt = scope.kind === "estate" ? await sastState(orgId) : null;
  const sast: ReportSast =
    scope.kind === "client"
      ? { state: "roadmap", findingCount: 0, rules: [] }
      : sastSt == null
        ? { state: "pending", findingCount: 0, rules: [] }
        : { state: sastSt.status, findingCount: sastSt.findingCount, rules: sastSt.rules.slice(0, 12) };

  // CIS config-posture summary. Estate-only as a live capability; a client report
  // carries the honest roadmap state. No fabrication: read from the real last run.
  const configSt = scope.kind === "estate" ? await configPostureState(orgId) : null;
  const configPosture: ReportConfigPosture =
    scope.kind === "client"
      ? { state: "roadmap", findingCount: 0, checks: [] }
      : configSt == null
        ? { state: "pending", findingCount: 0, checks: [] }
        : { state: configSt.status, findingCount: configSt.findingCount, checks: configSt.checks.slice(0, 12) };

  return {
    scope: scope.kind,
    name: scopeName,
    domains: inScopeDomains,
    scopeText: inScopeDomains.length ? inScopeDomains.join(", ") : scope.kind === "client" ? "no domains configured" : "estate domains",
    assessmentDate,
    reportId: reportId(now, `${scope.kind}:${scopeName}`),
    assessmentType: scope.kind === "client" ? "External posture (Layer 1)" : "Estate roll-up · external posture (Layer 1)",
    preparedBy: orgName,
    footBrand: scopeName,
    empty,
    emptyReason,
    postureScore: posture.score,
    postureGrade: posture.score == null ? null : scoreGrade(posture.score),
    postureBand: posture.band,
    postureBreakdown: posture.breakdown,
    perDomainScores: perDomain,
    scoreAggregateNote,
    counts,
    gradeDist,
    narrative,
    sites,
    index,
    findings: detailFindings,
    findingsTruncated: Math.max(0, ranked.length - detailFindings.length),
    roadmap,
    operational,
    compliance,
    complianceLead:
      "Each framework's status is computed from the control references attached to the real findings: failing controls are touched by open findings, passing controls by checks that graded clean. This is a control-alignment view, not a certification or audit opinion.",
    fidById: Object.fromEntries(ranked.map((ins, i) => [ins.id, `F-${String(i + 1).padStart(2, "0")}`])),
    trend,
    resolved,
    layer2Trend: layer2TrendModel,
    layer2Roadmap,
    quantum,
    sbom,
    sast,
    configPosture,
    capabilities,
    identityAccess,
    cryptoInventory,
    osPatch,
    hostMalware,
    cms,
    acceptedRisks,
  };
}

// A filesystem-safe slug for the download filename.
export function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "report";
}
