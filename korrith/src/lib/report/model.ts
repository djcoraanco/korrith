import type { Insight, Initiative, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient, reconcileFindings, acceptedRisksForScope, RISK_ACCEPTANCE_MAPPING } from "@/lib/insights";
import { severityCounts, findingType, REMEDIATION, isOperationalFinding, isHostLinkageFinding, type FindingType, type SeverityCounts } from "@/lib/cyber";
import { impersonationKillChainForScope } from "@/lib/agents/brand-impersonation-scan";
import { takedownRequestsForScope } from "@/lib/agents/takedown-request";
import { undergroundChainForScope } from "@/lib/agents/underground-chain";
import { credentialExposureLifecycleForScope } from "@/lib/agents/breach-data-validation";
import { adversaryDossierForScope } from "@/lib/agents/adversary-dossier";
import { fleetImmunityForScope } from "@/lib/agents/fleet-immunity";
import { detectionEngineeringForScope } from "@/lib/agents/detection-engineering";
import { pqcDeadlineClockForScope } from "@/lib/agents/pqc-deadline";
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
  type Reference,
} from "@/lib/cyber-detail";
import { resolveEstateHostLinks } from "@/lib/platform";
import { postureTrend } from "@/lib/posture-trend";
import { layer2Trend, layer2Snapshot, LAYER2_SOURCES } from "@/lib/layer2-posture";
import { quantumReadinessForScope, type QuantumReadiness } from "@/lib/crypto-probe";
import { sbomState, codeSigningReadiness } from "@/lib/agents/sbom";
import { ownAttestationPqReadiness } from "@/lib/agents/posture-attestation";
import { vulnScanState } from "@/lib/agents/vuln-scan";
import { kevEpssBadge } from "@/lib/agents/kev-epss";
import { sastState } from "@/lib/agents/sast";
import { configPostureState, isSuppressedConfigInsight } from "@/lib/agents/config-posture";
import { capabilityCoverageForScope, type CapabilityCoverage } from "@/lib/agents/coverage";
import { identityAccessState } from "@/lib/agents/identity-access";
import { nhiPostureForScope, type NhiDimension } from "@/lib/agents/nhi-posture";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { osPatchState, osEolForScope } from "@/lib/agents/os-patch";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { crowdsecState, crowdsecBreakdownLines, type CrowdsecBreakdown } from "@/lib/agents/crowdsec";
import type { ExposedServiceAssessment } from "@/lib/agents/exposed-service";
import { cmsScanForScope } from "@/lib/agents/cms-scan";
import { isDomainScannable } from "@/lib/domain-verify";
import { attributionFor } from "@/lib/attribution";
import { resolveAssetFindings } from "@/lib/asset-record";
import { buildExposureGraph, anticipatePaths, anticipatedGraph } from "@/lib/exposure-graph";
import { optimizeRemediation, type RemediationPlan } from "@/lib/argus/remediation";
import { matchNewsToEstate } from "@/lib/agents/news-bridge";
import { matchKevToFindings, kevCatalogStatus, type KevOverlay } from "@/lib/agents/kev";
import { exploitedNowForScope } from "@/lib/agents/exploited-now";
import { financialExposureForScope } from "@/lib/agents/financial-exposure";
import { triageExploitability, adversaryRelevanceForScope } from "@/lib/agents/exploitability-triage";
import { exploitableHeadLabel as unifiedExploitableHeadLabel } from "@/lib/unified-view";
import { incidentReportingReadiness } from "@/lib/agents/incident-reporting-readiness";
import { attackCoverageForScope, type AttackCoverageRow } from "@/lib/agents/adversary-emulation";
import { buildAssurance } from "@/lib/agents/validated-exposure-assurance";
import { proofReplaysForScope, replayProof } from "@/lib/agents/proof-replay";
import { RELIANCE_LANGUAGE_TEMPLATE } from "@/lib/agents/reliance-language";
import { supplyChainAssuranceForScope, LINK_STATE_ORDER, type LinkState } from "@/lib/agents/supply-chain-assurance";
import { owaspAgenticForScope } from "@/lib/agents/agent-safety-posture";
import { buildCompliancePacksSummary } from "@/lib/agents/compliance-evidence-pack";
import { auditEvidenceForScope, AUDIT_EVIDENCE_DISCLAIMER } from "@/lib/agents/audit-evidence";
import { longitudinalReasoning, businessWeight, businessWeightLabel, type LongitudinalReasoning } from "@/lib/argus/prioritization";
import { argusVerdict } from "@/lib/argus/narrative";
import { guardCodeAmplification } from "@/lib/argus/amplification-guard";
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
  // Layer 3 Phase 2: true when a gated, non-destructive probe confirmed this exposure is genuinely
  // live and reachable (an actively-validated finding). It raises confidence, never severity.
  validated: boolean;
};

export type IndexRow = { fid: string; title: string; sevLabel: string; sevClass: ReportCheck["sevClass"]; status: string; statusGreen: boolean };

// One ordered step of the "fix this first" remediation roadmap, derived from the
// real severity-ranked security findings.
export type RoadmapStep = { fid: string; title: string; sevLabel: string; sevClass: ReportCheck["sevClass"]; remediation: string; controls: string[]; host: string | null; knownExploited: boolean; kevDeadline: string | null };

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
  // The cover title and the per-page footer label, honest to what actually ran: they acknowledge Layer 2
  // when Layer 2 content is present for the scope, and stay Layer-1-only when only Layer 1 ran (so the
  // cover never claims host-internal coverage that did not happen, and never hides it when it did).
  coverTitle: string;
  footAssessment: string;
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
  // C3 -- NHI + secrets-sprawl posture, estate-only (like identityAccess). Each dimension carries its honest
  // state: "available" (a real count) or "unavailable" (not-wired, `text` = the "would assess once connected"
  // reason). An unavailable dimension has count null -- it NEVER renders as a 0 or as assessed.
  nhiPosture: { dimensions: { key: string; label: string; state: "available" | "unavailable"; count: number | null; text: string }[]; seam: string } | null;
  // Cryptographic inventory (crypto-inventory): the Layer 2 deepening of the Layer 1
  // quantum readout. Outside-in sections (transport, certs/keys, quantum) are live on
  // BOTH profiles; the host-internal primitives section is estate-read / client-
  // roadmap. Always present so the section renders on every profile.
  cryptoInventory: ReportCryptoInventory;
  // Q1 -- per-client PQC regulatory-deadline clock. CLIENT = its own frameworks (applicable / not-applicable /
  // unknown, each with its basis; an applicable dated framework carries daysRemaining + its cited source).
  // ESTATE = per-framework counts across active clients (counts only). Load-bearing honesty: an `unknown`
  // framework is NEVER a must-comply and never a countdown, on every surface. Moves no posture score.
  pqcDeadlineClock: {
    scope: "estate" | "client";
    now: string;
    frameworks: { id: string; name: string; source: string; date: string | null; status: "applicable" | "not-applicable" | "unknown"; basis: string; daysRemaining: number | null }[];
    frameworkCounts: { id: string; name: string; source: string; date: string | null; applicable: number; notApplicable: number; unknown: number }[];
    applicableCount: number;
  };
  // Q3b + Q3c -- post-quantum READINESS descriptors (org-level; same on both scopes). ownAttestation reads
  // classical-pending EVERYWHERE (postQuantum stays false; never rendered PQ-ready). codeSigning is
  // honest-unavailable with its LMS/XMSS citation. Read-only; moves no posture score. (Q3a agility index is
  // surfaced on /quantum only, like the Q2 CBOM -- it is not in this model.)
  pqcReadiness: {
    ownAttestation: { available: boolean; currentAlgorithm: string; postQuantum: boolean; state: string; pqStatus: string; targets: string[]; blockedOn: string; swapPoints: { location: string; change: string }[] };
    codeSigning: { state: "unavailable"; available: false; reason: string; provenanceObserved: { available: boolean; missing: number; weak: number; verified: number } | null; citation: { source: string; recommended: string; label: string } };
  };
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
  // Exposure graph / prioritized attack paths (CTEM): real findings modelled as ranked
  // attack paths. Empty when no path correlates (never a fabricated path). Scope-bound:
  // a client report carries only the client's paths, never estate-internal ones.
  exposureGraph: { paths: { title: string; sevLabel: string; steps: string[]; remediation: string }[]; empty: boolean };
  // Unified findings view: one place presenting the already-correlated code/runtime/external picture (the
  // exposure graph + the exploitability triage) together with the pre-quantum-crypto dimension. Composition
  // only (reads the same correlation), so it is parity-identical across renderers and moves no score. The
  // quantum status is an assessment (exposed / insufficient), never a validated break.
  unifiedView: { pathCount: number; exploitableCount: number; provenCount: number; exploitableHeadLabel: string; layerCounts: { code: number; runtime: number; identity: number; data: number; quantum: number }; quantumStatus: "exposed" | "insufficient"; quantumHeadline: string; empty: boolean };
  // Argus remediation intelligence (Part B): the minimum set of fixes that collapses the most
  // attack paths, ordered by paths-closed-per-fix ("fix these N and X of Y paths close"). Each
  // item cites the finding it resolves (fid) and the paths it closes. Honest when no paths.
  remediationPlan: RemediationPlan;
  // Argus anticipation: the top pre-emptive next actions, reasoned 2 to 3 hops AHEAD over the real
  // exposure graph from CONFIRMED footholds (the min-cut over the anticipated path set). Clearly
  // labelled anticipated (a projection, never a confirmed finding); honest-empty when no confirmed
  // foothold projects a further pivot. Surfaced into the next-actions on all three renderers. The
  // active-test VALIDATE proposals are deliberately NOT here (operator-only, never a client report).
  anticipatedActions: { title: string; detail: string }[];
  // News bridge "emerging threat, act now" items: where the outside world is actively exploiting
  // something this scope genuinely has (a real CVE/component/confirmed-exposure match against the
  // stored news). Surfaced into the next-actions like a top remediation, with the source link.
  // Scope-grounded (a client carries only its own scope's matches); honest-empty when none.
  emergingThreats: { title: string; detail: string; sourceUrl: string }[];
  // Adversary-emulation ATT&CK coverage view (Layer 3 Phase 5), for DEFENSIVE reporting only: what
  // was emulated in staging (benign proof), the technique, and the detection gap a defender should
  // close. Framing is always "here is the detection gap", never "here is how to attack". Operator-
  // only: estate carries the rows, a client carries the honest-empty view (these are operator
  // detection-gap items and never client-facing). Always present so the section renders on both.
  attackEmulation: { rows: AttackCoverageRow[]; empty: boolean };
  // Validated-exposure assurance (Layer 3 Phase 6), an audit-grade consolidation READ from the Phase
  // 2 to 5b validations: the validated-exposure ledger summary, the closed-loop status, the top
  // remediation prioritized by validated risk, the compliance-grade evidence mapping, and the
  // tamper-evident evidence-chain head. Scope-grounded (a client sees only its own validated
  // exposures); honest-empty when nothing has been validated. Present on BOTH profiles.
  assurance: {
    empty: boolean;
    ledgerCount: number;
    detectedUnvalidated: number;
    byPhase: { label: string; count: number }[];
    closedLoop: { state: string; count: number }[];
    prioritized: { title: string; sevLabel: string; validated: boolean; phaseLabel: string | null; pathsClosed: number }[];
    compliance: { framework: string; control: string; status: string; statement: string }[];
    chain: { head: string | null; eventCount: number; intact: boolean; brokenAtSeq: number | null };
  };
  // Phase 4.4 -- PROOF REPLAY: a READ-ONLY re-verification of past proofs from the tamper-evident custody
  // chain. Each proof is independently checkable on its OWN cryptography -- recompute the content hash,
  // verify the chain link, verify the Ed25519 signature against the pinned public key -- so the verdict is
  // crypto-DERIVED, not asserted. A sample of replayed proofs with their verdict + the integrity evidence,
  // plus the pinned key so a third party could re-verify offline (verifyProofReplay). Scope-grounded and
  // honest-empty when nothing is replayable. Present on BOTH profiles.
  proofReplay: {
    empty: boolean;
    replayableCount: number;
    algorithm: string | null;
    publicKeyId: string | null;
    disclaimer: string;
    sample: {
      what: string;
      who: string;
      when: string;
      verdict: "valid" | "invalid" | "unable-to-verify";
      verdictLabel: string;
      contentHashOk: boolean | null;
      chainLinkOk: boolean;
      chainIntact: boolean;
      signatureOk: boolean;
      contentHash: string;
      reason: string;
    }[];
  };
  // Compliance-grade validation evidence packs: the validated ledger packaged per framework (SOC 2, ISO
  // 27001, PCI DSS, HIPAA) as MAPPING-NOT-CERTIFICATION, honest-empty where a control has no validated
  // evidence. A compact per-framework summary (the full auditor-ready pack is a separate download).
  // Present on BOTH profiles with scope-correct counts.
  compliancePacks: {
    disclaimer: string;
    empty: boolean;
    frameworks: { framework: string; frameworkLabel: string; slug: string; evidencedControls: number; gapControls: number; totalControls: number; itemCount: number }[];
  };
  // X3 -- CONTINUOUS AUDIT-EVIDENCE: each control across 7 frameworks mapped to the VALIDATED findings that
  // EVIDENCE it, carried into the report so the four honest states + the evidence-not-certification framing
  // survive into the PDF. Coverage is COUNTS only (evidenced / partial / not-evidenced / out-of-scope) --
  // never a compliance % or grade, never "satisfied/compliant/certified". A sample of evidenced controls
  // carries its LINKED validated finding (findingId + proof hash) so the evidence is checkable in the PDF.
  auditEvidence: {
    disclaimer: string;
    frameworks: { framework: string; evidenced: number; partial: number; notEvidenced: number; outOfScope: number; total: number }[];
    evidencedSample: { framework: string; controlId: string; title: string; findingId: string; proofHash: string; phaseLabel: string }[];
  };
  // Phase 5 -- TRUST CENTER (channel / relying-party) summary: whether the holder has issued a shareable,
  // independently-verifiable attestation for this scope, how many proofs are independently re-verifiable, the
  // pinned signing-key fingerprint, and the versioned reliance language. It surfaces the honest posture the
  // report already carries (score/assurance/compliance) framed for a relying party -- it introduces NO new
  // score and NO rating. Present on BOTH profiles; a client sees its own, an estate a counts-only portfolio.
  trustCenter: {
    scope: "estate" | "client";
    attestationPresent: boolean;
    publicKeyId: string | null;
    relianceVersion: string;
    proofsVerifiable: number; // self-contained proofs a relying party can re-verify with no account
    proofsValid: number; // of those, how many replay valid in this render
  };
  // X1a -- AGENT-SAFETY POSTURE: Korrith's OWN reasoning agent (Argus) mapped to the OWASP Agentic Top 10,
  // a checkable self-attestation carried into the report so the honest states (INCLUDING the gaps) survive
  // into the PDF verbatim -- never a wins-only version. Each addressed/partial control carries its linked
  // evidence (file / symbol / covering test); a not-addressed control carries its honest reason. Constant
  // self-posture (the same on both profiles; scope only labels it). Introduces no score/rating.
  agentSafety: {
    summary: { addressed: number; partial: number; notAddressed: number; total: number };
    note: string;
    controls: { id: string; title: string; state: "addressed" | "partial" | "not-addressed"; detail: string; gap: string | null; evidence: { artifact: string; symbol: string | null; test: string | null }[] }[];
  };
  // Phase 5.3 -- SUPPLY-CHAIN ASSURANCE: the chain's per-rung link counts + the weakest-link freshness floor
  // (chainState). The rung labels are VERBATIM from the Stage-1 LINK_STATE_ORDER ladder (never a restated label
  // that could drift from the source of truth). Client carries its own links (label + rung); estate is
  // counts-only (no single link or label crosses). Honest-empty on both profiles. Moves no posture score.
  supplyChainAssurance: {
    scope: "estate" | "client";
    empty: boolean;
    chainState: string | null; // the weakest-link floor rung, verbatim; null when there are no links
    linkCount: number;
    byState: { rung: string; count: number }[]; // per-rung counts; rung verbatim from the ladder
    links: { label: string; state: string }[]; // CLIENT only; [] on estate (counts-only)
  };
  // Argus narrative + prioritization (Parts C/D): the authored one-sentence executive verdict
  // (register-appropriate for this scope), the longitudinal reasoning over the recorded sweep
  // history, and the business-context ranking weight (prioritization only, never the score).
  verdict: string;
  longitudinal: LongitudinalReasoning;
  business: { weight: number; label: string };
  // CISA KEV (Known Exploited Vulnerabilities) overlay: how many in-scope findings are
  // known-exploited (their CVE is genuinely on the federal KEV catalog), how many of those
  // carry a known ransomware association, and the nearest federal patch deadline. A priority
  // overlay only: it changes no posture score and no severity. Honest-empty (count 0) is the
  // common, correct state because most findings will not match KEV. catalogStale is true when
  // the stored catalog is past its refresh window, so the report can say so honestly.
  kev: { count: number; ransomwareCount: number; nearestDeadline: string | null; catalogStale: boolean };
  // Exploited-now: in-scope findings being actively exploited right now (composed KEV + EPSS + active-news
  // + telemetry). Reprioritization only; it never moves the posture score. Honest-empty (0) is common.
  exploitedNow: { count: number; leadCve: string | null; epssStale: boolean };
  // Business-risk financial-exposure overlay: a BOUNDED estimate (a range, never false precision) from
  // operator-provided inputs (sensitive-record count / revenue / asset value) + the real findings + a
  // CITED, dated breach-cost source. An OVERLAY only: it moves no posture score and no severity, and the
  // expected figure sits below the high end (anti-FUD). Honest-unavailable when no input is supplied.
  financialExposure: { available: boolean; band: string | null; rangeLabel: string | null; expectedLabel: string | null; basis: string | null; methodology: string; caveat: string; sourceLabel: string; reason: string };
  // Proven-exploitability triage: the unified head ranking across code, runtime and external findings.
  // A priority overlay only; it moves no score. Only the proven count is Layer 3-validated exploitable;
  // the rest are detected-not-validated with their reachability basis.
  exploitabilityTriage: { total: number; proven: number; internetReachable: number; activelyExploited: number; reachableInCode: number; unreachable: number; lead: { title: string; tierLabel: string } | null };
  // C2 -- exploitation-relevance ranking summary. Findings sequenced by grounded exploitation signal; the lead
  // carries its BASIS (so a rank never travels without its basis), and actor-attribution is an honest refusal
  // (never a fabricated named actor). Client lead = its top finding; estate lead = null (counts only). No score.
  threatRelevance: { total: number; signalCounts: Record<string, number>; lead: { title: string; basis: string[] } | null; actorAttributionAsserted: boolean; actorAttributionReason: string };
  // CIRCIA / Executive-Order incident-reporting READINESS lens (composed from Phase 6 validated findings
  // and the per-client covered-entity flag). A readiness lens only, NOT a legal determination; it moves
  // no posture score. Honest-unknown until the flag is set; honest-empty when nothing is validated.
  incidentReporting: { applicability: "covered-entity" | "not-covered" | "unknown"; applicabilityLabel: string; validatedCount: number; ransomwareImplicated: boolean; empty: boolean; disclaimer: string; obligations: { framework: "CIRCIA" | "Executive Order"; obligation: string; clockHours: 24 | 72; title: string }[] };
  // Accepted risks: documented, auditable risk acceptances with their rationale,
  // excluded from the open findings/counts but shown in their own labeled section on
  // BOTH profiles. Accepted is not the same as remediated.
  acceptedRisks: ReportAcceptedRisk[];
  // Phase 3.1 -- the impersonation kill chain (external-threat intelligence about the brand). Client-facing
  // (a client's OWN brand lookalikes), present on BOTH profiles: a client carries its confirmed lookalikes
  // with their honest per-stage chain; the estate carries a per-client COUNTS-ONLY roll-up (no single
  // client's domain detail crosses the boundary). Observation-only; it moves no posture score. Each stored
  // domain is a CONFIRMED real lookalike; an unverified stage reads unknown, never absent.
  impersonation: {
    scope: "estate" | "client";
    domainCount: number;
    armedCount: number; // confirmed weaponized/live
    newCount: number;
    // CLIENT detail (empty on estate).
    domains: { candidate: string; brandDomain: string; technique: string; stage: string; armed: boolean; sevLabel: string; probeNote: string }[];
    // ESTATE aggregate (empty on client).
    rollup: { clientName: string; domainCount: number; armedCount: number }[];
    headline: string;
    empty: boolean;
  };
  // D6 -- takedown / removal-request workflow. Composes the 3.1 armed lookalikes into prepared removal requests
  // with an honest lifecycle. THE LOAD-BEARING RULE carried into the report: a request is `removed` ONLY when
  // its state is `actioned` (content confirmed removed, with a confirmation reference) -- a submitted/
  // acknowledged request is NEVER rendered as removed/resolved. CLIENT detail; estate counts-only. No score.
  takedown: {
    scope: "estate" | "client";
    candidateCount: number;
    requests: { targetLabel: string; state: string; removed: boolean; confirmationRef: string | null }[]; // CLIENT only; [] on estate
    empty: boolean;
  };
  // D7 -- 5-stage underground-chain positioning. HONEST PARTIAL COVERAGE carried into the report: each stage's
  // state (live / roadmap / feed-gated / not-covered) survives verbatim, so a feed-gated stage is NEVER
  // rendered as covered and no full-chain-coverage claim appears. Pure composition; no score.
  undergroundChain: {
    scope: "estate" | "client";
    liveCount: number;
    roadmapCount: number;
    feedGatedCount: number;
    notCoveredCount: number;
    tally: string;
    stages: { stage: string; label: string; state: string; capability: string; findings: number | null }[];
  };
  // Phase 3.2 -- the credential-exposure lifecycle (continuous breach assurance). Client-facing (a client's
  // OWN leaked credentials), present on BOTH profiles: a client carries its exposures with their honest
  // lifecycle stage; the estate carries per-client COUNTS + estate-wide exposure-type PATTERNS only (no single
  // client's finding detail, secret, or fingerprint crosses the boundary). It moves no posture score. Honest
  // states render distinctly: exposed vs unverified vs proven-live vs re-proven-closed, never a fabricated
  // closed (a closure is earned only on a real gated re-proof).
  credentialExposure: {
    scope: "estate" | "client";
    total: number;
    exposed: number;
    provenLive: number; // armed: a leaked credential proven still accepted
    closed: number; // re-proven-closed: proven dead on a real gated re-check
    unverified: number; // could not prove live/dead (no validator wired) -- honest-unavailable, never closed
    validatorAvailable: boolean;
    // CLIENT detail (empty on estate). No secret, no fingerprint -- the title names the client's own asset.
    items: { title: string; stage: string; check: string; armed: boolean; unverified: boolean; sevLabel: string }[];
    // ESTATE aggregate (empty on client).
    rollup: { clientName: string; total: number; provenLive: number; closed: number; unverified: number }[];
    patterns: { exposureType: string; count: number }[];
    headline: string;
    empty: boolean;
  };
  // Phase 3.3 -- the adversary's-eye dossier. Composes the outside-in signal into one attacker's-eye view and
  // reasons the most likely path in. GROUNDING IS RENDERED VISIBLY: every reasoned-path step carries the
  // backing finding's fid + title, so a reader sees the path is built from genuine findings, not imagined.
  // Severity/confidence are honest: a hypothesis path reads lower-confidence (capped by the amplification
  // guard), never a dramatized breach. Estate = portfolio threat picture + shared-infra patterns, walled. No
  // score movement.
  dossier: {
    scope: "estate" | "client";
    empty: boolean;
    headline: string;
    // CLIENT detail (empty on estate).
    path: {
      title: string;
      confidence: "proven" | "corroborated" | "hypothesis";
      sevLabel: string;
      framing: string;
      steps: { text: string; backing: { fid: string; title: string }[] }[]; // grounding, rendered visibly
      remediation: string;
      proposed: boolean; // a gated validation is proposed (propose-only; runs nothing without authorization)
    } | null;
    footprint: { kind: string; label: string; confidence: string; sevLabel: string }[];
    // ESTATE aggregate (empty on client).
    rollup: { clientName: string; entryVectorCount: number; corroboratedCount: number; topConfidence: string }[];
    sharedPatterns: { kind: string; pattern: string; clientCount: number }[];
  };
  // Phase 4.1 -- fleet immunity (privacy-preserving cross-client herd immunity). ABSTRACT CLASS PATTERNS ONLY.
  // Estate: which coarse pattern classes are circulating (each carried by >= K distinct clients, so no single
  // source is derivable) with a k-anonymous client count, plus per-client matched counts and fleet coverage.
  // Client: "your fleet-derived protections" -- the abstract patterns this client has been checked against and
  // its honest per-pattern state (matched vs checked-clear). The client view carries NO cross-client count and
  // NEVER a source client, domain, secret, or another client's data. Moves no posture score.
  fleetImmunity: {
    scope: "estate" | "client";
    empty: boolean;
    headline: string;
    // ESTATE aggregate (empty on client).
    circulating: { kind: string; label: string; clientCount: number; provenance: string; protection: string }[];
    rollup: { clientName: string; matchedPatterns: number }[];
    coverage: { clientsWithProtection: number; totalClients: number };
    // CLIENT detail (empty on estate). Abstract class only; no cross-client count, no source client.
    protections: { kind: string; label: string; checked: boolean; matched: boolean; matchCount: number; protection: string; proposed: boolean }[];
  };
  // Phase 4.3 -- detection-engineering loop: AUTHORED detections (concrete, portable rules) that would catch a
  // validated attack next time, composing the fleet CLASS patterns + the purple-team ATT&CK catalog. INERT:
  // every detection is deployed:false (a proposal, pushed to nothing, running nothing). Grounded, honest
  // coverage -- authored (proposal) / gap-open (a real emulation found the technique undetected) /
  // proven-to-catch (a real gated re-validation observed it detected) -- never a fabricated "protected". A
  // fleet detection is authored from the ABSTRACT class only, so it is ownerless (no source client derivable).
  // Estate = fleet + purple-team coverage; a client = its own fleet-derived detections. Honest-empty where no
  // validated pattern to build from. Present on BOTH profiles; moves no posture score.
  detectionEngineering: {
    scope: "estate" | "client";
    empty: boolean;
    headline: string;
    coverage: { authored: number; gapOpen: number; provenToCatch: number };
    allInert: boolean; // every authored detection carries deployed:false (asserted; a report never shows a deployed rule)
    detections: { title: string; kind: string; mitre: string | null; status: string; coverage: string; logsource: string; provenance: string; deployed: boolean }[];
  };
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
  // The vuln-DB freshness, so the report never reads a stale/unavailable known-vuln count as a fresh clean.
  vulnDbStatus: "none" | "fresh" | "stale" | "unavailable";
  vulnDbAsOf: string | null; // ISO date for a stale read, else null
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
  // PQC regulatory-deadline overlay + live migration clock (a reprioritization/urgency overlay; moves no
  // score or severity; every deadline is a real published, cited date). Present on both profiles.
  quantumDeadlines?: { assessed: boolean; now: string; citations: { source: string; scope: string; label: string; date: string }[]; assets: { domain: string; keyAlgorithm: string; nearestSource: string | null; nearestLabel: string | null; deadlineDate: string | null; daysRemaining: number | null; urgency: string }[] };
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

// The severity word implied by a curated CVSS-style band (its leading "low/medium/high/critical:"), or
// null when the band has no leading severity word. The curated vector is the DISPLAY source of truth, so
// where a finding shows both a severity label and a curated vector they read consistently (no "High" label
// beside a vector that computes medium). DISPLAY ONLY: it never changes insight.severity (the canonical
// severity used for the counts, the tiles and the locked posture score).
function bandSeverity(band: string | null | undefined): Severity | null {
  const m = (band ?? "").toLowerCase().match(/^(low|medium|high|critical)\b/);
  return m ? (m[1] as Severity) : null;
}
// The severity to DISPLAY for a finding: the curated CVSS band where it has a leading severity word, else
// the finding's own severity. Aligns the label to the vector for display consistency only.
function displaySeverityOf(cvssBand: string | null | undefined, insightSeverity: Severity): Severity {
  return bandSeverity(cvssBand) ?? insightSeverity;
}
// The display severity for a raw insight, derived from its finding type's curated CVSS band. Used by the
// index and roadmap so the per-finding severity label is consistent with the finding card (and the PPTX,
// which reads these), and always agrees with the curated vector. Canonical insight.severity (the counts,
// tiles and locked posture score) is untouched.
function displaySevForInsight(ins: { title: string; sourceAgent: string; severity: Severity }): Severity {
  return displaySeverityOf(CVSS[findingType(ins)]?.band ?? null, ins.severity);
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
    // Exposed-service deepening: state what is actually exposed (service, version, EOL,
    // CVEs with their KEV/EPSS priority) and the authorization-gated credential posture,
    // not just the open port. This is evidence; the remediation stays distinct.
    const assessed = (atEv.assessed as ExposedServiceAssessment[] | undefined) ?? [];
    for (const a of assessed) {
      const ver = a.versionDisclosed ? `${a.product ?? a.service} ${a.version}` : `${a.product ?? a.service} (version not disclosed)`;
      const eolPart = a.eol.kind === "eol" ? ` · END OF LIFE${a.eol.eolDate ? ` ${a.eol.eolDate}` : ""}` : a.eol.kind === "outdated" ? ` · outdated (latest ${a.eol.latestCycle ?? "?"})` : "";
      const cvePart = a.cveState === "found" ? ` · ${a.cves.length} CVE${a.cves.length === 1 ? "" : "s"}${a.cves.some((c) => c.onKev) ? " (on CISA KEV)" : ""}` : a.cveState === "unavailable" ? " · CVE match unavailable" : a.cveState === "clean" ? " · no known CVE" : "";
      evidence.push({ k: `service :${a.port}`, cls: a.eol.kind === "eol" || a.cves.some((c) => c.onKev) ? "miss" : "", v: `${ver}${eolPart}${cvePart}` });
      evidence.push({ k: `credentials :${a.port}`, v: a.credentialPosture === "not-assessed-authorization-required" ? "not assessed (authorization required)" : "authorized for testing (Layer 3, not run this phase)" });
    }
  }

  // The DISPLAY severity for this finding: aligned to the curated CVSS-style vector where it has a leading
  // severity word, so the label and the vector shown together always agree. Display only; insight.severity
  // (the canonical severity for the counts, tiles and locked posture score) is untouched.
  const displaySev = displaySeverityOf(cvss ? cvss.band : null, insight.severity);

  // Severity line: real word + rationale. The curated CVSS-style vector is shown
  // on its own row (labelled as a curated assessment), matching the detail page.
  let severityLine: string;
  if (isHost) {
    severityLine = "High (unverifiable). Not an exploit; hosting-level posture is a blind spot until the host is confirmed.";
  } else {
    const reason = severityReason(displaySev).replace(/^[^:]+:\s*/, "");
    severityLine = `${sevWord(displaySev)}. ${reason.charAt(0).toUpperCase()}${reason.slice(1)}`;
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
    rail: isHost ? "high" : sevRail(displaySev),
    scoreBig: isHost ? "n/a" : sevWord(displaySev),
    scoreLabel: isHost ? "Needs input" : "Severity",
    scoreColorVar: isHost ? "var(--red)" : sevColorVar(displaySev),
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
    // The displayed label is aligned to the curated vector, so the two never disagree and no clarifier is
    // needed. (insight.severity is unchanged; this is display alignment only.)
    cvssClarify: false,
    validated: insight.validationStatus === "confirmed_live",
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
  const allFindingsRaw = scope.kind === "client" ? await insightsForClient(orgId, scope.clientId, siteIds) : await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, orderBy: { createdAt: "desc" } });
  // Dedup genuine duplicates so a finding re-raised across scans appears once in the report. The identity
  // is asset + title + source (entityType:entityId:title:sourceAgent); the query is createdAt desc, so the
  // first (most recent) survives. This collapses ONLY true duplicates: a DISTINCT finding (a different
  // asset, title, or source) is never dropped. Applied before the security/operational split so every
  // report surface (index, detail, roadmap, PPTX, one-pager) dedupes consistently. It moves no score: the
  // posture score is computed from the Layer 1 graded checks, not the finding count.
  const seenFindingKey = new Set<string>();
  const allFindings = allFindingsRaw.filter((f) => {
    // Grounding guard: a documented-suppressed config-posture finding (a confirmed false positive) is
    // dropped from the report so it cannot headline the verdict, the roadmap or the counts as if active.
    // It is removed by design and surfaced honestly on the config-posture card, never silently elsewhere.
    if (isSuppressedConfigInsight(f.sourceAgent, f.title)) return false;
    const key = `${f.entityType}::${f.entityId}::${f.title}::${f.sourceAgent}`;
    if (seenFindingKey.has(key)) return false;
    seenFindingKey.add(key);
    return true;
  });
  const operationalFindings = allFindings.filter((f) => isOperationalFinding(f));
  // Security findings only feed the index, detail, narrative, roadmap and counts.
  const rawFindings = allFindings.filter((f) => !isOperationalFinding(f) && (scope.kind === "estate" || !isHostLinkageFinding(f)));
  const ranked = [...rawFindings].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));

  // Phase D0 (inert): resolve any asset-record-attributed finding among the ranked set to its AssetRecord,
  // so it reports under its owning client (a website asset reports under its linked site's host). Nothing
  // emits asset-record findings yet, so this resolves nothing today and the report is byte-identical.
  const assetResolutions = await resolveAssetFindings(orgId, ranked.filter((i) => i.entityType === "asset-record").map((i) => i.entityId));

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
    // Phase D0 (inert): a website asset-record finding reports under its linked Site's host exactly as a
    // site finding does; a non-website asset has no host. Resolves nothing today (no asset-record findings).
    if (entityType === "asset-record") {
      const a = assetResolutions.get(entityId);
      if (a?.sourceSiteId) {
        const s = siteRows.find((r) => r.id === a.sourceSiteId);
        const ev = latest.get(a.sourceSiteId);
        return { host: s?.domain?.name ?? s?.name ?? null, payload: ev?.payload ?? null, linked: Boolean(links.get(a.sourceSiteId)?.onEstate) };
      }
      return { host: null, payload: null, linked: false };
    }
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
    sevLabel: isHostFinding(ins) ? "High" : sevWord(displaySevForInsight(ins)),
    sevClass: isHostFinding(ins) ? "sev-high" : sevChipClass(displaySevForInsight(ins)),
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
    // Phase D0 (inert): an asset-record finding labels and attributes under its AssetRecord's owning client
    // (a website asset reads through its linked site). Resolves nothing today (no asset-record findings).
    const assetRes = ins.entityType === "asset-record" ? assetResolutions.get(ins.entityId) : undefined;
    const scopeLabel = siteRec
      ? `site ${siteRec.name}${siteRec.client?.name ? ` · client ${siteRec.client.name}` : ""}`
      : assetRes
        ? `asset ${assetRes.name}${assetRes.clientName ? ` · client ${assetRes.clientName}` : ""}`
        : ins.entityType;
    // The shared resolver: the owning client/brand, or the explicit estate label.
    const attr = attributionFor(ins.entityType, assetRes ? assetRes.clientName : siteRec?.client?.name);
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

  // CISA KEV overlay: a finding whose CVE is on the Known Exploited Vulnerabilities catalog is
  // known-exploited and carries a federal patch-deadline badge. Priority overlay only; it changes no
  // severity and no score. Scope-grounded (a client carries only its own).
  const kevOverlays = await matchKevToFindings(orgId, scope);
  const kevByFinding = new Map(kevOverlays.map((k) => [k.findingId, k]));
  const kevLabelOf = (k: KevOverlay): string => (k.deadline ? (k.deadline.overdue ? `federal deadline OVERDUE (${k.dueDate?.toISOString().slice(0, 10)})` : `federal deadline in ${k.deadline.daysToDue}d (${k.dueDate?.toISOString().slice(0, 10)})`) : "on CISA KEV (no due-date)");

  // Prioritized remediation roadmap: the real security findings in severity order,
  // each with its one-line remediation and control references. "Fix this first."
  const roadmap: RoadmapStep[] = ranked.map((ins, i) => {
    const type = findingType(ins);
    const ctx = hostOfSite(ins.entityType, ins.entityId);
    const isHost = isHostFinding(ins);
    const k = kevByFinding.get(ins.id);
    return {
      fid: `F-${String(i + 1).padStart(2, "0")}`,
      title: ins.title,
      sevLabel: isHost ? "High" : sevWord(displaySevForInsight(ins)),
      sevClass: isHost ? "sev-high" : sevChipClass(displaySevForInsight(ins)),
      remediation: ins.recommendation ?? REMEDIATION[type],
      controls: CONTROL_MAP[type].map((c) => `${c.fw} · ${c.ctrl.split(" - ")[0].trim()}`).slice(0, 3),
      host: ctx.host,
      knownExploited: !!k,
      kevDeadline: k ? kevLabelOf(k) : null,
    };
  });
  // KEV summary for the report: how many in-scope findings are known-exploited, ransomware-flagged,
  // and the nearest federal deadline. Honest-empty (zero) when nothing matches.
  const kevNearest = kevOverlays.map((k) => k.deadline?.daysToDue).filter((d): d is number => typeof d === "number").sort((a, b) => a - b)[0];
  const kevStatus = await kevCatalogStatus();
  const kevSummary = {
    count: kevOverlays.length,
    ransomwareCount: kevOverlays.filter((k) => k.knownRansomwareUse).length,
    nearestDeadline: kevOverlays.length === 0 ? null : kevNearest == null ? "no due-date on record" : kevNearest < 0 ? `${Math.abs(kevNearest)} day(s) OVERDUE` : `${kevNearest} day(s) to the nearest federal deadline`,
    catalogStale: kevStatus.stale,
  };
  // Exploited-now summary: how many in-scope findings are being actively exploited right now (composing
  // KEV + EPSS + active-exploitation news + live telemetry). Reprioritization only; it moves no score.
  // Honest-empty (zero) is common. Scope-grounded (a client sees only its own).
  const exploitedNow = await exploitedNowForScope(orgId, scope);
  const exploitedNowSummary = { count: exploitedNow.items.length, leadCve: exploitedNow.items[0]?.cveId ?? null, epssStale: exploitedNow.epss.stale };

  // Business-risk financial-exposure overlay: a bounded estimate grounded in operator-provided inputs, the
  // real findings, and a cited breach-cost source. An overlay only (moves no score); honest-unavailable
  // when no input is supplied. Present on BOTH profiles.
  const fin = await financialExposureForScope(orgId, scope);
  const financialExposure = { available: fin.available, band: fin.band, rangeLabel: fin.rangeLabel, expectedLabel: fin.expectedLabel, basis: fin.basis, methodology: fin.methodology, caveat: fin.caveat, sourceLabel: fin.sourceLabel, reason: fin.reason };
  // Proven-exploitability triage: the unified head ranking across code, runtime and external findings.
  // Priority overlay only; it moves no score. Only the proven tier is Layer 3-validated exploitable.
  const triage = await triageExploitability(orgId, scope);
  const exploitabilityTriageSummary = {
    total: triage.items.length,
    proven: triage.tierCounts.proven,
    internetReachable: triage.tierCounts["internet-reachable"],
    activelyExploited: triage.tierCounts["actively-exploited"],
    reachableInCode: triage.tierCounts["reachable-in-code"],
    unreachable: triage.tierCounts.unreachable,
    lead: triage.items[0] ? { title: triage.items[0].title, tierLabel: triage.items[0].tierLabel } : null,
  };

  // C2 -- exploitation-relevance ranking (grounded signal, basis-carrying, honest actor-attribution refusal).
  const relevanceRaw = await adversaryRelevanceForScope(orgId, scope);
  const relLead = relevanceRaw.ranked[0] ?? null; // client scope carries the ranked list; estate is counts-only (null lead)
  const threatRelevance = {
    total: relevanceRaw.total,
    signalCounts: relevanceRaw.signalCounts as Record<string, number>,
    lead: relLead ? { title: relLead.title, basis: relLead.basis } : null,
    actorAttributionAsserted: relevanceRaw.actorAttribution.available, // always false -- honest refusal by construction
    actorAttributionReason: relevanceRaw.actorAttribution.reason,
  };

  // PCI readiness lens (commerce) and CRA readiness (EU market): in scope for the flagged
  // client, or for the estate when any client carries the flag. Readiness only, never a
  // certification or conformity declaration.
  const clientFlags = scope.kind === "client" ? await prisma.client.findUnique({ where: { id: scope.clientId }, select: { commerce: true, euMarket: true, criticality: true } }) : null;
  const commerce = scope.kind === "client" ? (clientFlags?.commerce ?? false) : (await prisma.client.count({ where: { orgId, commerce: true } })) > 0;
  const euMarket = scope.kind === "client" ? (clientFlags?.euMarket ?? false) : (await prisma.client.count({ where: { orgId, euMarket: true } })) > 0;
  const compliance = computeCompliance({
    findings: ranked.map((ins) => ({ id: ins.id, title: ins.title, type: findingType(ins) })),
    passedTypes: passedTypesFromChecks(reportChecks, ranked.map((ins) => findingType(ins))),
    commerce,
    euMarket,
    // The estate's own machine-readable SBOM confirms the CRA inventory duty; a client's
    // SBOM is host-gated, so it is not confirmed outside-in.
    sbomAvailable: scope.kind === "estate" ? (await sbomState(orgId)) != null : false,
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
  // Whether genuine Layer 2 (host-internal) content actually ran for this scope: a Layer 2 capability
  // was covered (found or clean), not merely roadmap. The cover title and footer reflect this so they
  // never claim Layer 2 when only Layer 1 ran, nor hide it when Layer 2 results are in the body.
  const hasLayer2 = l2snap.covered > 0;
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
  // C3 -- NHI posture (estate-only in the report, like identity-access). Carry the honest state per dimension.
  const nhiSt = scope.kind === "estate" ? await nhiPostureForScope(orgId, scope) : null;
  const nhiDim = (key: string, label: string, d: NhiDimension) => ({ key, label, state: d.state, count: d.state === "available" ? d.count : null, text: d.state === "available" ? d.detail : d.reason });
  const nhiPosture = nhiSt
    ? {
        dimensions: [
          nhiDim("exposed-keys", "Exposed API keys / hardcoded credentials", nhiSt.exposedKeysAndCreds),
          nhiDim("oauth-apps", "OAuth application grants (non-AI)", nhiSt.oauthApps),
          nhiDim("dormant", "Dormant / stale machine accounts", nhiSt.dormantMachineAccounts),
          nhiDim("over-priv", "Over-privileged machine identities", nhiSt.overPrivilegedMachineIdentities),
          nhiDim("blast-radius", "Blast radius of a machine-credential compromise", nhiSt.blastRadius),
          nhiDim("inventory", "Full machine-identity inventory", nhiSt.machineIdentityInventory),
        ],
        seam: nhiSt.aiIdentitySeam,
      }
    : null;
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
    quantumDeadlines: {
      assessed: ci.quantumReadiness.deadlineOverlay.assessed,
      now: ci.quantumReadiness.deadlineOverlay.now,
      citations: ci.quantumReadiness.deadlineOverlay.citations.map((c) => ({ source: c.source, scope: c.scope, label: c.label, date: c.date })),
      assets: ci.quantumReadiness.deadlineOverlay.assets.map((a) => ({ domain: a.domain, keyAlgorithm: a.keyAlgorithm, nearestSource: a.nearestSource, nearestLabel: a.nearestLabel, deadlineDate: a.deadlineDate, daysRemaining: a.daysRemaining, urgency: a.urgency })),
    },
    findingCount: ci.findings.length,
  };

  // Q1 -- per-client PQC regulatory-deadline clock. Composes the applicability layer (from the client's OWN
  // flags) over the general per-asset overlay. CLIENT = its own frameworks; ESTATE = counts across active
  // clients (counts only, no client detail crossing). Read-only; moves no posture score. daysRemaining is
  // derived ONLY for an applicable, dated framework -- an unknown/not-applicable framework never gets a
  // countdown (the load-bearing anti-FUD rule, carried into the report copy on every surface).
  const pqcClock = await pqcDeadlineClockForScope(orgId, scope);
  const pqcNowMs = Date.parse(pqcClock.now);
  const pqcFrameworks =
    pqcClock.scope === "client"
      ? pqcClock.frameworks.map((f) => ({ id: f.id, name: f.name, source: f.source, date: f.date, status: f.status, basis: f.basis, daysRemaining: f.status === "applicable" && f.date ? Math.ceil((Date.parse(f.date) - pqcNowMs) / 86_400_000) : null }))
      : [];
  const pqcCounts = pqcClock.scope === "estate" ? pqcClock.frameworkCounts : [];
  const pqcDeadlineClock = {
    scope: pqcClock.scope,
    now: pqcClock.now,
    frameworks: pqcFrameworks,
    frameworkCounts: pqcCounts,
    applicableCount: pqcClock.scope === "client" ? pqcFrameworks.filter((f) => f.status === "applicable").length : pqcCounts.filter((c) => c.applicable > 0).length,
  };

  // Q3b + Q3c -- PQ readiness descriptors (org-level). Read-only; the own attestation stays classical-pending
  // (postQuantum false, never PQ-ready in any surface) and code-signing is honest-unavailable with its citation.
  const attPqRead = await ownAttestationPqReadiness(orgId);
  const codeSignRead = await codeSigningReadiness(orgId);
  const pqcReadiness = {
    ownAttestation: { available: attPqRead.available, currentAlgorithm: attPqRead.currentAlgorithm, postQuantum: attPqRead.postQuantum, state: attPqRead.state, pqStatus: attPqRead.pqStatus, targets: attPqRead.targets, blockedOn: attPqRead.blockedOn, swapPoints: attPqRead.swapPoints.map((s) => ({ location: s.location, change: s.change })) },
    codeSigning: { state: codeSignRead.state, available: codeSignRead.available, reason: codeSignRead.reason, provenanceObserved: codeSignRead.provenanceObserved, citation: { source: codeSignRead.citation.source, recommended: codeSignRead.citation.recommended, label: codeSignRead.citation.label } },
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
    vulnDbStatus: cmsSt.vulnDbStatus,
    vulnDbAsOf: cmsSt.vulnDbAsOf ? cmsSt.vulnDbAsOf.toISOString().slice(0, 10) : null,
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

  // Exposure graph / prioritized attack paths (CTEM), scope-bound: a client report
  // carries only the client's paths, never estate-internal ones. Empty graph honestly
  // when no path correlates. The amplification guard's corroboration set (Layer 3 validated, or KEV /
  // exploited-now actively exploited) lets a genuinely corroborated code finding escalate while a lone,
  // reachable-only code finding is held at a capped, non-severe tier.
  const activeExploitationIds = new Set<string>([
    ...allFindings.filter((f) => f.validationStatus === "confirmed_live" || f.validationStatus === "emulated_benign_proof").map((f) => f.id),
    ...kevOverlays.map((k) => k.findingId),
    ...exploitedNow.items.map((i) => i.findingId),
  ]);
  const exposure = await buildExposureGraph(orgId, scope, { corroboratedCodeIds: activeExploitationIds });
  const exposureGraph = {
    paths: exposure.paths.slice(0, 6).map((p) => ({ title: p.title, sevLabel: sevWord(p.severity), steps: p.steps, remediation: p.remediation })),
    empty: exposure.empty,
  };

  // Unified findings view (composition): present the already-correlated graph + triage picture grouped by
  // layer, alongside the pre-quantum-crypto dimension. Built from the model values already computed (the
  // exposure graph, the triage, and the quantum readiness), so it is parity-identical and moves no score.
  const unifiedLayerCounts: { code: number; runtime: number; identity: number; data: number; quantum: number } = { code: 0, runtime: 0, identity: 0, data: 0, quantum: 0 };
  for (const n of exposure.nodes) {
    const layer = n.kind === "code" ? "code" : n.kind === "service" || n.kind === "surface" || n.kind === "host" ? "runtime" : n.kind === "privilege" ? "identity" : "data";
    unifiedLayerCounts[layer] += 1;
  }
  const unifiedQuantumStatus: "exposed" | "insufficient" = quantum.enough && quantum.status === "exposed" ? "exposed" : "insufficient";
  if (unifiedQuantumStatus === "exposed") unifiedLayerCounts.quantum = quantum.assessedDomains;
  const unifiedView = {
    pathCount: exposure.paths.length,
    exploitableCount: triage.exploitableCount,
    provenCount: triage.provenCount,
    // The SAME shared label every surface renders (PROOF-HONESTY: "proven" is reserved for Layer 3
    // validated, never the reachable head). Computed from the same triage values, so it is byte-identical
    // to the dashboard's buildUnifiedView label and never drifts.
    exploitableHeadLabel: unifiedExploitableHeadLabel(triage.exploitableCount, triage.provenCount),
    layerCounts: unifiedLayerCounts,
    quantumStatus: unifiedQuantumStatus,
    quantumHeadline: quantum.headline,
    empty: exposure.empty && unifiedQuantumStatus !== "exposed",
  };

  // Argus remediation intelligence: the path-collapsing minimum fix set, with each item's
  // finding id mapped to its report display id (F-NN).
  const fidOf = (id: string): string | null => {
    const i = ranked.findIndex((r) => r.id === id);
    return i >= 0 ? `F-${String(i + 1).padStart(2, "0")}` : null;
  };
  const rawPlan = optimizeRemediation(exposure);
  const remediationPlan: RemediationPlan = { ...rawPlan, items: rawPlan.items.map((it) => ({ ...it, fid: fidOf(it.findingId) })) };

  // Argus anticipation: reason 2 to 3 hops ahead from CONFIRMED footholds over the real graph, then
  // reuse the same min-cut to surface the cheapest pre-emptive fixes. Labelled anticipated, honest-
  // empty when nothing projects forward. Active-test VALIDATE proposals are intentionally excluded
  // here so they never reach a client-facing report.
  const confirmedIds = new Set(allFindings.filter((f) => f.validationStatus === "confirmed_live").map((f) => f.id));
  const anticipated = anticipatePaths(exposure, confirmedIds, 3);
  const antPlan = optimizeRemediation(anticipatedGraph(exposure, anticipated));
  const anticipatedActions = antPlan.items.slice(0, 3).map((it) => ({ title: it.title, detail: `${it.remediation} Breaks ${it.pathsClosed.length} anticipated path${it.pathsClosed.length === 1 ? "" : "s"} before they are taken.` }));

  // News bridge "emerging threat, act now": where the outside world is actively exploiting something
  // this scope genuinely has. Scope-grounded (matchNewsToEstate reads this scope's own findings only),
  // so a client report carries only its own matches and an estate-only match never leaks. Honest-empty
  // when there is no real identifier overlap. Surfaced into the next-actions like a top remediation.
  const bridgeMatches = await matchNewsToEstate(orgId, scope);
  const emergingThreats = bridgeMatches.slice(0, 3).map((b) => ({ title: `Act now: ${b.findingTitle}`, detail: `${b.explanation} (${b.news.sourceName}, ${b.news.publishedAt.toISOString().slice(0, 10)}).`, sourceUrl: b.news.sourceUrl }));

  // Adversary-emulation ATT&CK coverage (Phase 5), DEFENSIVE only. Estate carries the emulated
  // techniques and their detection gaps; a client carries the honest-empty view (operator-only).
  const attackEmulation = await attackCoverageForScope(orgId, scope);

  // Validated-exposure assurance (Phase 6): a READ-ONLY consolidation of the Phase 2 to 5b validations
  // into an audit-grade summary. append:false here so a report render records nothing (the /assurance
  // surface anchors the evidence chain). Scope-grounded and honest-empty when nothing was validated.
  const asr = await buildAssurance(orgId, scope, { append: false });
  const phaseCounts = new Map<string, number>();
  for (const l of asr.ledger) phaseCounts.set(l.phaseLabel, (phaseCounts.get(l.phaseLabel) ?? 0) + 1);
  const assurance = {
    empty: asr.empty,
    ledgerCount: asr.ledger.length,
    detectedUnvalidated: asr.detectedUnvalidatedCount,
    byPhase: [...phaseCounts.entries()].map(([label, count]) => ({ label, count })),
    closedLoop: (["proven_exploitable", "remediated", "proven_closed", "re_open"] as const).map((s) => ({ state: s, count: asr.closedLoopSummary[s] })),
    prioritized: asr.prioritized.slice(0, 5).map((p) => ({ title: p.title, sevLabel: sevWord(p.severity), validated: p.validated, phaseLabel: p.phaseLabel, pathsClosed: p.pathsClosed })),
    compliance: asr.compliance.map((c) => ({ framework: c.framework, control: c.control, status: c.status, statement: c.statement })),
    chain: { head: asr.chain.head, eventCount: asr.chain.eventCount, intact: asr.chain.intact, brokenAtSeq: asr.chain.brokenAtSeq },
  };

  // Phase 4.4 -- proof replay: re-verify a sample of past proofs from the tamper-evident custody chain.
  // Read-only; the verdict is derived from each proof's own hash chain + Ed25519 signature, never asserted.
  // Signs the sampled artifacts with the existing attestation key (records nothing). Honest-empty when none.
  const replayVerdictLabel: Record<"valid" | "invalid" | "unable-to-verify", string> = { valid: "VALID", invalid: "INVALID", "unable-to-verify": "undetermined" };
  const replayList = await proofReplaysForScope(orgId, scope);
  const replaySample: ReportModel["proofReplay"]["sample"] = [];
  let replayKeyId: string | null = null;
  for (const p of replayList.proofs.slice(-6).reverse()) {
    const r = await replayProof(orgId, scope, p.seq);
    if (r.artifact) replayKeyId = r.artifact.publicKeyId;
    replaySample.push({
      what: r.record ? `${r.record.entryType}${r.record.proofTitle ? ` · ${r.record.proofTitle}` : ` · ${r.record.backingRef}`}` : `seq ${p.seq}`,
      who: r.record?.collectedBy ?? p.collectedBy,
      when: (r.record?.collectedAt ?? p.collectedAt).slice(0, 10),
      verdict: r.verdict,
      verdictLabel: replayVerdictLabel[r.verdict],
      contentHashOk: r.contentHashOk,
      chainLinkOk: r.chainLinkOk,
      chainIntact: r.chainIntact,
      signatureOk: r.signatureOk,
      contentHash: (r.record?.contentHash ?? "").slice(0, 16),
      reason: r.reason,
    });
  }
  const proofReplay = {
    empty: replayList.empty,
    replayableCount: replayList.proofs.length,
    algorithm: replayList.empty ? null : "ed25519",
    publicKeyId: replayKeyId,
    disclaimer: "Each proof is re-verified from the tamper-evident custody chain and is independently checkable on its own cryptography (recompute the content hash, check the hash-chain link, verify the Ed25519 signature against the pinned public key) with no Korrith account. The verdict is crypto-derived, not asserted.",
    sample: replaySample,
  };

  // Compliance-grade validation evidence packs (Phase 6 composition): the same scope-bound validated
  // ledger packaged into framework-specific, auditor-ready packs (SOC 2, ISO 27001, PCI DSS, HIPAA),
  // each mapping only real validated evidence to control references as MAPPING-NOT-CERTIFICATION, with
  // honest-empty gaps. The model carries the compact per-framework summary (the full pack is an operator
  // /client download); the same four frameworks on both profiles (parity), with scope-correct counts.
  const compliancePacks = await buildCompliancePacksSummary(orgId, scope);

  // X3 -- continuous audit-evidence, compacted for the report. Four-state per-framework COUNTS (never a
  // compliance % / grade) + a sample of evidenced controls with their linked validated finding, so the
  // evidence-not-certification framing and the linked evidence survive into the PDF verbatim.
  const auditEv = await auditEvidenceForScope(orgId, scope);
  const auditEvidence = {
    disclaimer: AUDIT_EVIDENCE_DISCLAIMER,
    frameworks: auditEv.frameworks.map((f) => ({ framework: f.framework, evidenced: f.summary.evidenced, partial: f.summary.partial, notEvidenced: f.summary.notEvidenced, outOfScope: f.summary.outOfScope, total: f.summary.total })),
    evidencedSample: auditEv.frameworks.flatMap((f) =>
      f.controls.flatMap((c) =>
        c.state === "evidenced" || c.state === "partial"
          ? c.evidence.slice(0, 1).map((e) => ({ framework: f.framework, controlId: c.controlId, title: c.title, findingId: e.findingId, proofHash: e.proofHash, phaseLabel: e.phaseLabel }))
          : [],
      ),
    ).slice(0, 8),
  };

  // Phase 5 -- Trust Center summary. Composes the pieces already in this model + the versioned reliance
  // language + the holder's issued attestation (read-only; does NOT call buildTrustCenter, which would rebuild
  // this model). Surfaces the honest posture already computed, framed for a relying party; no new score/rating.
  const tcScopeKey = scope.kind === "client" ? `client:${scope.clientId}` : "estate";
  const tcKind = scope.kind === "client" ? "client" : "estate-portfolio";
  const tcAtt = await prisma.attestation.findFirst({ where: { orgId, scopeKey: tcScopeKey, kind: tcKind, status: "active" }, orderBy: { issuedAt: "desc" }, select: { publicKeyId: true } });
  const trustCenter = {
    scope: scope.kind,
    attestationPresent: !!tcAtt,
    publicKeyId: tcAtt?.publicKeyId ?? proofReplay.publicKeyId ?? null,
    relianceVersion: RELIANCE_LANGUAGE_TEMPLATE.version,
    proofsVerifiable: proofReplay.sample.length,
    proofsValid: proofReplay.sample.filter((s) => s.verdict === "valid").length,
  };

  // X1a -- agent-safety posture (OWASP Agentic Top 10), the checkable self-attestation, compacted for the
  // report. The gaps (partial / not-addressed) are carried verbatim so the PDF never renders a wins-only
  // version. Pure static mapping over our own code; no DB, no score.
  const asp = owaspAgenticForScope(scope);
  const agentSafety = {
    summary: asp.summary,
    note: asp.note,
    controls: asp.controls.map((c) => ({
      id: c.id,
      title: c.title,
      state: c.state,
      detail: c.state === "not-addressed" ? c.reason : c.rationale,
      gap: c.state === "partial" ? c.gap : null,
      evidence: c.state === "not-addressed" ? [] : c.evidence.map((e) => ({ artifact: e.artifact, symbol: e.symbol ?? null, test: e.test ?? null })),
    })),
  };

  // Phase 5.3 -- supply-chain assurance: the per-rung link counts + weakest-link floor, derive-on-read.
  // Rung labels come verbatim from LINK_STATE_ORDER. Client carries its own links; estate is counts-only.
  const scaRaw = await supplyChainAssuranceForScope(orgId, scope);
  const scaByState = scaRaw.scope === "estate"
    ? scaRaw.byState
    : LINK_STATE_ORDER.reduce((acc, s) => { acc[s] = scaRaw.links.filter((l) => l.state === s).length; return acc; }, {} as Record<LinkState, number>);
  const supplyChainAssurance = {
    scope: scaRaw.scope,
    empty: scaRaw.empty,
    chainState: scaRaw.chainState,
    linkCount: scaRaw.scope === "estate" ? scaRaw.linkCount : scaRaw.links.length,
    byState: LINK_STATE_ORDER.map((rung) => ({ rung, count: scaByState[rung] })),
    links: scaRaw.scope === "client" ? scaRaw.links.map((l) => ({ label: l.label, state: l.state })) : [],
  };

  // CIRCIA / Executive-Order incident-reporting READINESS lens (composes the Phase 6 validated ledger and
  // the per-client covered-entity flag). A readiness lens only, NOT a legal determination; honest-unknown
  // until the flag is set, not-applicable where no obligation is implicated. It moves no posture score.
  const incidentReadiness = await incidentReportingReadiness(orgId, scope);
  const incidentReporting = {
    applicability: incidentReadiness.applicability,
    applicabilityLabel: incidentReadiness.applicabilityLabel,
    validatedCount: incidentReadiness.validatedCount,
    ransomwareImplicated: incidentReadiness.ransomwareImplicated,
    empty: incidentReadiness.empty,
    disclaimer: incidentReadiness.disclaimer,
    obligations: incidentReadiness.obligations.slice(0, 8).map((o) => ({ framework: o.framework, obligation: o.obligation, clockHours: o.clockHours, title: o.title })),
  };

  // Argus prioritization + narrative (Parts C/D), all grounded in this scope's real data. The
  // business weight ranks findings only and never touches the posture score; the longitudinal
  // reasoning reads the recorded sweep history; the verdict is authored from them.
  const criticality = scope.kind === "client" ? (clientFlags?.criticality ?? "standard") : "standard";
  const business = { weight: businessWeight({ commerce, euMarket, criticality }), label: businessWeightLabel({ commerce, euMarket, criticality }) };
  const longitudinal = longitudinalReasoning(trendData, ranked);
  // Amplification guard for the lead finding: a single unvalidated code signal (e.g. one SAST finding)
  // must not, on its own, drive a severe RCE or portfolio-level verdict. When the top finding is a
  // reachable-only, unvalidated code finding, the verdict carries the honest "detected, not validated"
  // framing instead. A corroborated finding (Layer 3 validated, or reachable AND actively exploited) is
  // unaffected and escalates legitimately. This changes the narrative only; it moves no posture score.
  const leadFinding = ranked[0] ?? null;
  let topFindingGuard: { suppressSevere: boolean; note: string } | null = null;
  if (leadFinding) {
    const guard = guardCodeAmplification({
      sourceAgent: leadFinding.sourceAgent,
      severity: leadFinding.severity,
      reachable: exposure.paths.some((p) => p.findingIds.includes(leadFinding.id)),
      activelyExploited: kevOverlays.some((k) => k.findingId === leadFinding.id) || exploitedNow.items.some((i) => i.findingId === leadFinding.id),
      validated: leadFinding.validationStatus === "confirmed_live" || leadFinding.validationStatus === "emulated_benign_proof",
    });
    if (guard.isCode && !guard.allowsSevereNarrative) topFindingGuard = { suppressSevere: true, note: guard.note };
  }
  const verdict = argusVerdict(
    {
      scope: scope.kind,
      name: scopeName,
      score: posture.score,
      grade: posture.score == null ? null : scoreGrade(posture.score),
      counts,
      total: counts.critical + counts.high + counts.medium + counts.low + counts.info,
      topFinding: ranked[0]?.title ?? null,
      topFindingGuard,
      pathsCloseSummary: remediationPlan.empty ? null : remediationPlan.summary,
      trajectory: longitudinal.trajectory,
      isRegression: longitudinal.regression.isRegression,
      businessLabel: business.label,
      businessWeight: business.weight,
    },
    scope.kind === "client" ? "client" : "operator"
  );

  // Phase 3.1 -- the impersonation kill chain section. Client-facing (the brand's own lookalikes) and present
  // on both profiles: client detail vs estate per-client counts. Observation-only; moves no posture score.
  const kc = await impersonationKillChainForScope(orgId, scope);
  const kcRollup = kc.rollup.filter((r) => r.domainCount > 0);
  const impersonation = {
    scope: kc.scope,
    domainCount: kc.domainCount,
    armedCount: kc.armedCount,
    newCount: kc.newCount,
    domains: kc.domains.slice(0, 40).map((d) => ({
      candidate: d.candidate,
      brandDomain: d.brandDomain,
      technique: d.technique,
      stage: d.stage,
      armed: d.armed,
      sevLabel: sevWord(d.severity as Severity),
      probeNote: !d.httpProbed ? "content and live not probed (HTTP probe off): unknown, never assumed absent" : "",
    })),
    rollup: kcRollup.map((r) => ({ clientName: r.clientName, domainCount: r.domainCount, armedCount: r.armedCount })),
    headline:
      kc.domainCount === 0
        ? "No confirmed impersonation lookalikes in scope (honest-empty)."
        : kc.scope === "client"
          ? `${kc.domainCount} confirmed lookalike${kc.domainCount === 1 ? "" : "s"} of this brand; ${kc.armedCount} armed (weaponized or live).`
          : `${kc.domainCount} confirmed lookalikes across the portfolio; ${kc.armedCount} armed, on ${kcRollup.length} client${kcRollup.length === 1 ? "" : "s"}.`,
    empty: kc.domainCount === 0,
  };

  // D6 -- takedown / removal-request workflow, compacted for the report. `removed` is true ONLY for an
  // `actioned` request (content confirmed removed, with a confirmation reference), so a submitted request is
  // never rendered as removed in the PDF. Client detail; estate counts-only.
  const takedownWf = await takedownRequestsForScope(orgId, scope);
  const takedown = {
    scope: takedownWf.scope,
    candidateCount: takedownWf.candidateCount,
    requests: takedownWf.requests.map((r) => ({
      targetLabel: r.targetLabel,
      state: r.lifecycle.state,
      removed: r.lifecycle.state === "actioned",
      confirmationRef: r.lifecycle.state === "actioned" ? r.lifecycle.confirmationRef : null,
    })),
    empty: takedownWf.candidateCount === 0,
  };

  // D7 -- 5-stage underground-chain, compacted for the report. Each stage's honest state is carried verbatim
  // (a feed-gated / not-covered stage is never rendered as covered), and the tally states the real partial
  // split, never full-chain coverage.
  const chainModel = await undergroundChainForScope(orgId, scope);
  const undergroundChain = {
    scope: chainModel.scope,
    liveCount: chainModel.liveCount,
    roadmapCount: chainModel.roadmapCount,
    feedGatedCount: chainModel.feedGatedCount,
    notCoveredCount: chainModel.notCoveredCount,
    tally: chainModel.tally,
    stages: chainModel.stages.map((s) => ({ stage: s.stage, label: s.label, state: s.state, capability: s.capability, findings: s.findings })),
  };

  // Phase 3.2 -- the credential-exposure lifecycle section. Client detail vs estate per-client counts +
  // estate-wide type patterns. Fingerprint-safe (the reader never touches a secret/fingerprint); no score.
  const ce = await credentialExposureLifecycleForScope(orgId, scope);
  const ceRollup = ce.rollup.filter((r) => r.total > 0);
  const credentialExposure = {
    scope: ce.scope,
    total: ce.counts.total,
    exposed: ce.counts.exposed,
    provenLive: ce.counts.provenLive,
    closed: ce.counts.closed,
    unverified: ce.counts.unverified,
    validatorAvailable: ce.validatorAvailable,
    items: ce.items.slice(0, 40).map((i) => ({ title: i.title, stage: i.stage, check: i.check, armed: i.armed, unverified: i.unverified, sevLabel: sevWord(i.severity as Severity) })),
    rollup: ceRollup.map((r) => ({ clientName: r.clientName, total: r.total, provenLive: r.provenLive, closed: r.closed, unverified: r.unverified })),
    patterns: ce.patterns,
    headline:
      ce.counts.total === 0
        ? "No credential exposures in scope (honest-empty)."
        : ce.scope === "client"
          ? `${ce.counts.total} credential exposure${ce.counts.total === 1 ? "" : "s"}; ${ce.counts.provenLive} proven live, ${ce.counts.closed} re-proven-closed, ${ce.counts.unverified} unverified.`
          : `${ce.counts.total} credential exposure${ce.counts.total === 1 ? "" : "s"} across the portfolio; ${ce.counts.provenLive} proven live, ${ce.counts.closed} re-proven-closed, on ${ceRollup.length} client${ceRollup.length === 1 ? "" : "s"}.`,
    empty: ce.counts.total === 0,
  };

  // Phase 3.3 -- the adversary's-eye dossier. Render the grounding VISIBLY: each reasoned-path step carries the
  // backing finding's fid + title. Severity/confidence are honest (a hypothesis reads lower-confidence, capped).
  const dossierRaw = await adversaryDossierForScope(orgId, scope);
  const dossierFindingIds = new Set<string>();
  if (dossierRaw.mostLikelyPathIn) for (const s of dossierRaw.mostLikelyPathIn.steps) for (const id of s.findingIds) dossierFindingIds.add(id);
  for (const v of dossierRaw.footprint) for (const id of v.findingIds) dossierFindingIds.add(id);
  const dossierTitleById = new Map((dossierFindingIds.size ? await prisma.insight.findMany({ where: { orgId, id: { in: [...dossierFindingIds] } }, select: { id: true, title: true } }) : []).map((r) => [r.id, r.title] as const));
  const dossier = {
    scope: dossierRaw.scope,
    empty: dossierRaw.empty,
    headline: dossierRaw.headline,
    path: dossierRaw.mostLikelyPathIn
      ? {
          title: dossierRaw.mostLikelyPathIn.title,
          confidence: dossierRaw.mostLikelyPathIn.confidence,
          sevLabel: sevWord(dossierRaw.mostLikelyPathIn.severity),
          framing: dossierRaw.mostLikelyPathIn.framing,
          steps: dossierRaw.mostLikelyPathIn.steps.map((s) => ({ text: s.text, backing: s.findingIds.map((id) => ({ fid: fidOf(id) ?? "—", title: dossierTitleById.get(id) ?? "(finding)" })) })),
          remediation: dossierRaw.mostLikelyPathIn.remediation,
          proposed: dossierRaw.mostLikelyPathIn.proposedValidation !== null,
        }
      : null,
    footprint: dossierRaw.footprint.slice(0, 20).map((v) => ({ kind: v.kind, label: v.label, confidence: v.confidence, sevLabel: sevWord(v.severity) })),
    rollup: dossierRaw.rollup.map((r) => ({ clientName: r.clientName, entryVectorCount: r.entryVectorCount, corroboratedCount: r.corroboratedCount, topConfidence: r.topConfidence })),
    sharedPatterns: dossierRaw.sharedPatterns.map((p) => ({ kind: p.kind, pattern: p.pattern, clientCount: p.clientCount })),
  };

  // Phase 4.1 -- fleet immunity. Abstract class patterns only; the client view omits the cross-client count and
  // never names a source. Estate carries the circulating picture + coverage; client carries its own protections.
  const fleetRaw = await fleetImmunityForScope(orgId, scope);
  const fleetTotalClients = scope.kind === "estate" ? await prisma.client.count({ where: { orgId, status: "active" } }) : 0;
  const fleetImmunity = {
    scope: fleetRaw.scope,
    empty: fleetRaw.empty,
    headline: fleetRaw.empty
      ? "No fleet patterns are circulating yet (honest-empty)."
      : fleetRaw.scope === "estate"
        ? `${fleetRaw.circulating.length} abstract pattern class${fleetRaw.circulating.length === 1 ? "" : "es"} circulating across the fleet; ${fleetRaw.rollup.length} client${fleetRaw.rollup.length === 1 ? "" : "s"} protected.`
        : `Checked against ${fleetRaw.protections.length} circulating fleet pattern${fleetRaw.protections.length === 1 ? "" : "s"}; ${fleetRaw.protections.filter((p) => p.matched).length} match your own exposure.`,
    circulating: fleetRaw.circulating.map((p) => ({ kind: p.kind, label: p.label, clientCount: p.clientCount, provenance: p.provenance, protection: p.protection })),
    rollup: fleetRaw.rollup.map((r) => ({ clientName: r.clientName, matchedPatterns: r.matchedPatterns })),
    coverage: { clientsWithProtection: fleetRaw.rollup.length, totalClients: fleetTotalClients },
    // CLIENT: abstract class only; NO clientCount (cross-client aggregate withheld from a client), NO source.
    protections: fleetRaw.protections.map((p) => ({ kind: p.pattern.kind, label: p.pattern.label, checked: p.checked, matched: p.matched, matchCount: p.matchCount, protection: p.pattern.protection, proposed: p.proposedValidation !== null })),
  };

  // Phase 4.3 -- detection-engineering: authored detections composed from the fleet class patterns + the
  // purple-team catalog. INERT (deployed:false on each); honest coverage; ownerless fleet detections. The
  // reader runs no active test. Honest-empty when nothing validated to build from. append:false-equivalent
  // (read-only). Scope-grounded on both profiles.
  const deRaw = await detectionEngineeringForScope(orgId, scope);
  const detectionEngineering = {
    scope: deRaw.scope,
    empty: deRaw.empty,
    headline: deRaw.empty
      ? "No validated pattern to author a detection from yet (honest-empty)."
      : `${deRaw.detections.length} authored detection${deRaw.detections.length === 1 ? "" : "s"} (${deRaw.coverage.provenToCatch} proven-to-catch, ${deRaw.coverage.gapOpen} gap-open, ${deRaw.coverage.authored} authored); every one is a proposal, deployed to nothing.`,
    coverage: deRaw.coverage,
    allInert: deRaw.detections.every((d) => d.deployed === false),
    detections: deRaw.detections.slice(0, 12).map((d) => ({ title: d.title, kind: d.kind, mitre: d.mitre, status: d.status, coverage: d.coverage, logsource: d.logsource, provenance: d.provenance, deployed: d.deployed })),
  };

  return {
    scope: scope.kind,
    name: scopeName,
    domains: inScopeDomains,
    scopeText: inScopeDomains.length ? inScopeDomains.join(", ") : scope.kind === "client" ? "no domains configured" : "estate domains",
    assessmentDate,
    reportId: reportId(now, `${scope.kind}:${scopeName}`),
    assessmentType: (scope.kind === "client" ? "" : "Estate roll-up · ") + (hasLayer2 ? "external + Layer 2 posture" : "external posture (Layer 1)"),
    coverTitle: hasLayer2 ? "Posture & Assurance Report" : "External Posture & Assurance Report",
    footAssessment: hasLayer2 ? "External + Layer 2 Posture Assessment" : "External Posture Assessment",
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
    // Argus authors the verdict as the leading sentence of the executive narrative, then the
    // grounded assessment follows. Every sentence traces to the real findings.
    narrative: [verdict, ...narrative],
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
    nhiPosture,
    cryptoInventory,
    pqcDeadlineClock,
    pqcReadiness,
    osPatch,
    hostMalware,
    cms,
    exposureGraph,
    unifiedView,
    remediationPlan,
    anticipatedActions,
    emergingThreats,
    attackEmulation,
    assurance,
    proofReplay,
    compliancePacks,
    auditEvidence,
    trustCenter,
    agentSafety,
    supplyChainAssurance,
    verdict,
    longitudinal,
    business,
    kev: kevSummary,
    exploitedNow: exploitedNowSummary,
    financialExposure,
    exploitabilityTriage: exploitabilityTriageSummary,
    threatRelevance,
    incidentReporting,
    acceptedRisks,
    impersonation,
    takedown,
    undergroundChain,
    credentialExposure,
    dossier,
    fleetImmunity,
    detectionEngineering,
  };
}

// A filesystem-safe slug for the download filename.
export function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "report";
}
