import type { ReportModel } from "@/lib/report/model";
import { POSTURE_SCORE_LABEL } from "@/lib/posture-score";
import { brandMarks } from "@/lib/report/logo";
import type { SeverityCounts } from "@/lib/cyber";

/*
 * The executive one-pager: a single A4 page summary, built from the SAME real
 * ReportModel the PDF report and the PPTX deck read, so it never drifts from them.
 * Profile aware and client-boundary-safe: an estate one-pager is portfolio-wide
 * (overall posture, the clients most at risk, the estate's own infrastructure line,
 * and an honestly-labelled operational-signal line); a client one-pager is scoped to
 * that client only, in plain language, and never carries estate internals, another
 * client, or operator-only signals (the operational line, the clients-at-risk
 * ranking and the estate-infra line are null on a client).
 *
 * No fabrication: every value is derived from the model's real findings and honest
 * states. Operational signals (such as the CrowdSec community blocklist) are never
 * rendered as client attacks; they appear only on the estate, labelled as
 * infrastructure signal rather than risk.
 */

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export type OnePagerTrend = { direction: "up" | "down" | "flat" | "insufficient"; delta: number | null; label: string };
export type OnePagerPriority = { label: string; sevLabel: string };
export type OnePagerCompliance = { framework: string; status: string };
export type OnePagerClientAtRisk = { name: string; sevLabel: string; openCount: number };

export type OnePagerModel = {
  scope: "estate" | "client";
  name: string;
  scopeText: string;
  assessmentDate: string;
  reportId: string;
  preparedBy: string;
  footBrand: string;
  footAssessment: string;
  verdict: string;
  score: number | null;
  grade: string | null;
  band: "green" | "amber" | "red" | null;
  trend: OnePagerTrend;
  coverage: { domainsAssessed: number; capabilitiesLive: number; lastSweep: string; cadence: string };
  counts: SeverityCounts;
  totalFindings: number;
  priorities: OnePagerPriority[];
  nextActions: string[];
  // News bridge "act now" items: an externally active exploit on something this scope genuinely has.
  // Leads the next actions when present. Honest-empty when there is no real match.
  emergingThreats: string[];
  // Argus anticipation: the top pre-emptive actions reasoned 2 to 3 hops ahead over the real graph,
  // clearly labelled anticipated. Honest-empty when no confirmed foothold projects a further pivot.
  anticipatedActions: string[];
  // Validated-exposure assurance headline (Phase 6), scope-grounded on BOTH profiles: the count of
  // actively proven exposures and the closed-loop / evidence-chain state, honest-empty when none.
  assuranceLine: string;
  // Phase 4.4 -- proof replay: a one-line summary that the past proofs re-verify on their own cryptography.
  proofReplayLine: string;
  // Compliance-grade validation evidence packs headline (mapping-not-certification), on BOTH profiles:
  // the per-framework evidenced-control counts from the scope-bound validated ledger.
  compliancePacksLine: string;
  // Business-risk financial-exposure headline (a bounded estimate, an overlay that moves no score), on
  // BOTH profiles: the estimated range when operator inputs are supplied, else honest-unavailable.
  financialExposureLine: string;
  // CISA KEV (Known Exploited Vulnerabilities) headline: how many in-scope findings are known-exploited
  // and the nearest federal patch deadline. Null when nothing matches (the common, honest state), so a
  // clean scope adds no line and the page stays exactly one page. Scope-grounded (client sees only its own).
  kevLine: string | null;
  // The optimized-remediation headline ("fix these N and X of Y paths close"), or null when
  // there is no correlated attack path to collapse.
  remediationSummary: string | null;
  compliance: OnePagerCompliance[];
  quantum: string;
  // Q1 -- the PQC regulatory-deadline clock, one honest line. An unknown-basis framework is never asserted as a
  // deadline you must meet (carried verbatim intent from the model). Present on both profiles.
  pqcDeadlineClockLine: string;
  // Q3b + Q3c -- PQ readiness, one honest line. NEVER reads PQ-ready: own attestation is classical-pending,
  // code-signing is honest-unavailable. Present on both profiles (org-level).
  pqcReadinessLine: string;
  // Estate-only (null on a client, enforcing the client boundary).
  operationalLine: string | null;
  clientsAtRisk: OnePagerClientAtRisk[] | null;
  estateInfraLine: string | null;
  // Adversary-emulation ATT&CK coverage line (defensive, operator-only). Null on a client.
  attackEmulationLine: string | null;
  // Unified findings view exploitable-head line, on BOTH profiles. Renders the SAME shared honest label
  // as the PDF, PPTX and dashboards (PROOF-HONESTY: "proven" reserved for Layer 3). Null when the unified
  // view is honestly empty.
  unifiedHeadLine: string | null;
  // Impersonation kill chain one-line summary. On BOTH profiles (client-facing external threat). Null when
  // honestly empty. "armed" counts only confirmed weaponized/live stages.
  impersonationLine: string | null;
  // Credential-exposure lifecycle one-line summary (Phase 3.2). On BOTH profiles. Null when honestly empty.
  credentialExposureLine: string | null;
  // Adversary's-eye dossier one-line summary (Phase 3.3). On BOTH profiles. Null when honestly empty.
  dossierLine: string | null;
  // Fleet immunity one-line summary (Phase 4.1). On BOTH profiles. Null when honestly empty.
  fleetLine: string | null;
  // Phase 4.3 -- detection engineering: a one-line summary of authored (INERT) detection coverage.
  detectionLine: string | null;
  // Phase 5 -- Trust Center: a one-line summary of the relying-party bundle + reliance version (guard-clean).
  trustCenterLine: string;
  // Phase 5.3 -- supply-chain assurance: a one-line chain summary (weakest-link floor). Honest-empty => null.
  supplyChainAssuranceLine: string | null;
};

const SEV_WEIGHT: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0, pass: 0 };
function sevWeight(label: string): number {
  return SEV_WEIGHT[label.trim().toLowerCase().split(" ")[0]] ?? 0;
}

function buildTrend(model: ReportModel): OnePagerTrend {
  const scored = model.trend.points.filter((p) => p.score != null);
  if (!model.trend.enough || scored.length < 2) return { direction: "insufficient", delta: null, label: "not enough sweep history yet to show a trend" };
  const last = scored[scored.length - 1].score as number;
  const prev = scored[scored.length - 2].score as number;
  const delta = last - prev;
  if (delta > 0) return { direction: "up", delta, label: `up ${delta} since the previous sweep` };
  if (delta < 0) return { direction: "down", delta, label: `down ${-delta} since the previous sweep` };
  return { direction: "flat", delta: 0, label: "unchanged since the previous sweep" };
}

export function buildOnePager(model: ReportModel): OnePagerModel {
  const c = model.counts;
  const total = c.critical + c.high + c.medium + c.low + c.info;

  // Top priorities (3-5): the exposure-graph attack paths first (highest leverage),
  // then the severity-ranked remediation roadmap, deduped, in executive language.
  const prioritySeen = new Set<string>();
  const priorities: OnePagerPriority[] = [];
  for (const p of model.exposureGraph.paths) {
    if (prioritySeen.has(p.title)) continue;
    prioritySeen.add(p.title);
    priorities.push({ label: p.title, sevLabel: p.sevLabel });
    if (priorities.length >= 5) break;
  }
  for (const r of model.roadmap) {
    if (priorities.length >= 5) break;
    if (prioritySeen.has(r.title)) continue;
    prioritySeen.add(r.title);
    priorities.push({ label: r.title, sevLabel: r.sevLabel });
  }

  // Recommended next actions (top 3): the OPTIMIZED remediation set (Argus part B), the
  // minimum fixes that collapse the most attack paths, ordered by paths-closed-per-fix. When
  // there are no attack paths the optimizer is empty and we fall back to the cheapest-link
  // remediations from the roadmap, so the line stays honest and never invents a path.
  const actionSeen = new Set<string>();
  const nextActions: string[] = [];
  const pushAction = (text: string | undefined | null) => {
    const t = (text ?? "").trim();
    if (!t || actionSeen.has(t) || nextActions.length >= 3) return;
    actionSeen.add(t);
    nextActions.push(t);
  };
  for (const it of model.remediationPlan.items) pushAction(`${it.remediation} (closes ${it.pathsClosed.length} path${it.pathsClosed.length === 1 ? "" : "s"})`);
  if (nextActions.length === 0) for (const r of model.roadmap) pushAction(r.remediation);

  // News bridge "act now" items lead the next actions when present (an externally active exploit on
  // something this scope genuinely has). Honest-empty when there is no real match.
  const emergingThreats: string[] = model.emergingThreats.slice(0, 2).map((a) => `${a.title}: ${a.detail}`);

  // Anticipated next actions (top 2): the pre-emptive fixes Argus projects 2 to 3 hops ahead. Always
  // labelled anticipated so they are never read as a confirmed exposure. Honest-empty when none.
  const anticipatedActions: string[] = model.anticipatedActions.slice(0, 2).map((a) => `${a.title}: ${a.detail}`);

  // Compliance snapshot: every reported framework with its honest status, including
  // the PCI DSS and CRA readiness lenses (shown "Not in scope" when not applicable).
  const compliance: OnePagerCompliance[] = model.compliance.map((a) => ({ framework: a.framework, status: a.status }));

  // CISA KEV headline: only emitted when at least one in-scope finding genuinely matches the KEV
  // catalog, so a clean scope never carries a fabricated line and the page stays one page. A priority
  // overlay only; it moves no score and no severity.
  const kevLine: string | null = model.kev.count
    ? `${model.kev.count} known-exploited (CISA KEV)${model.kev.ransomwareCount ? `, ${model.kev.ransomwareCount} ransomware-associated` : ""}${model.kev.nearestDeadline ? `; ${model.kev.nearestDeadline}` : ""}. Priority overlay only: no change to the score or any severity.${model.kev.catalogStale ? " Stored KEV catalog past its refresh window." : ""}`
    : null;

  const q = model.quantum;
  const quantum = q.enough
    ? `${q.assessedDomains} of ${q.totalDomains} ${q.totalDomains === 1 ? "domain uses" : "domains use"} classical TLS and are quantum-exposed: harvest-now-decrypt-later means traffic captured today could be decrypted once a cryptographically relevant quantum computer exists.`
    : "Insufficient transport signal to assess quantum readiness yet; the harvest-now-decrypt-later threat model applies once classical TLS is observed.";

  // Q1 -- one honest PQC-deadline line. Applicable frameworks bind on a recorded basis (nearest dated shown);
  // unknown-basis frameworks are shown, NEVER asserted as a must-comply. Estate is counts-only.
  const pc = model.pqcDeadlineClock;
  let pqcDeadlineClockLine: string;
  if (pc.scope === "client") {
    if (pc.applicableCount > 0) {
      const dated = pc.frameworks.filter((f) => f.status === "applicable" && f.date && f.daysRemaining != null).sort((a, b) => (a.daysRemaining ?? 0) - (b.daysRemaining ?? 0));
      const nearest = dated[0];
      pqcDeadlineClockLine = `PQC regulatory deadlines: ${pc.applicableCount} framework${pc.applicableCount === 1 ? "" : "s"} bind this client on a recorded basis${nearest ? `, nearest ${nearest.name} by ${nearest.date} (${nearest.daysRemaining} days, ${nearest.source})` : ""}. Frameworks with no recorded basis (e.g. FIPS 140-2, CNSA 2.0) read unknown — shown, never a deadline you must meet.`;
    } else {
      pqcDeadlineClockLine = "PQC regulatory deadlines: none bind this client on a recorded basis (not a fabricated urgency; unknown-basis frameworks are unknown, not cleared).";
    }
  } else {
    const applies = pc.frameworkCounts.filter((f) => f.applicable > 0).length;
    pqcDeadlineClockLine = `PQC regulatory deadlines (counts across active clients): ${applies} framework${applies === 1 ? "" : "s"} apply to at least one client; unknown-basis frameworks (FIPS 140-2, CNSA 2.0) counted as unknown, never asserted. Counts only — no client detail crosses.`;
  }

  // Q3b + Q3c -- one honest PQ-readiness line. Own attestation reads classical-pending (NEVER PQ-ready);
  // code-signing is honest-unavailable with its citation.
  const oa = model.pqcReadiness.ownAttestation;
  const pqcReadinessLine = oa.available
    ? `Post-quantum readiness: own attestation is ${oa.currentAlgorithm} (classical) — post-quantum signing pending (postQuantum ${oa.postQuantum}), never PQ-ready; code/firmware signing readiness is honest-unavailable (no signing-algorithm producer wired), ${model.pqcReadiness.codeSigning.citation.recommended} recommended.`
    : `Post-quantum readiness: no attestation key issued yet (honest-unavailable) — classically signed when issued, PQ pending; code/firmware signing readiness is honest-unavailable, ${model.pqcReadiness.codeSigning.citation.recommended} recommended.`;

  // Estate-only signals. Null on a client, which is what enforces the client boundary.
  let operationalLine: string | null = null;
  let clientsAtRisk: OnePagerClientAtRisk[] | null = null;
  let estateInfraLine: string | null = null;
  let attackEmulationLine: string | null = null;
  if (model.scope === "estate") {
    {
      const actorAttributed = model.attackEmulation.rows.filter((r) => r.actors.length).length;
      attackEmulationLine = model.attackEmulation.empty
        ? "Adversary emulation: no ATT&CK technique emulated in staging yet (defensive assurance, operator-only)."
        : `Adversary emulation: ${model.attackEmulation.rows.length} ATT&CK technique${model.attackEmulation.rows.length === 1 ? "" : "s"} emulated in staging with a benign proof${actorAttributed ? `, ${actorAttributed} attributed to an active threat actor` : ""}, each with a detection gap to close (defensive assurance, operator-only).`;
    }
    operationalLine = model.operational.length
      ? `Operational signals (estate infrastructure, not client risk): ${model.operational.map((o) => o.title).join("; ")}.`
      : "No operational signals on the estate infrastructure this assessment.";

    // Clients ranked by their highest-severity open findings, from the severity-ranked
    // findings (a client never appears with another client's data).
    const byClient = new Map<string, OnePagerClientAtRisk>();
    for (const f of model.findings) {
      if (f.attribution.kind !== "client") continue;
      const name = f.attribution.label;
      const cur = byClient.get(name) ?? { name, sevLabel: f.scoreLabel, openCount: 0 };
      cur.openCount += 1;
      if (sevWeight(f.scoreLabel) > sevWeight(cur.sevLabel)) cur.sevLabel = f.scoreLabel;
      byClient.set(name, cur);
    }
    clientsAtRisk = [...byClient.values()].sort((a, b) => sevWeight(b.sevLabel) - sevWeight(a.sevLabel) || b.openCount - a.openCount).slice(0, 4);

    const estateOwn = model.findings.filter((f) => f.attribution.kind === "estate").length;
    estateInfraLine = estateOwn
      ? `Estate infrastructure: ${estateOwn} open ${estateOwn === 1 ? "finding" : "findings"} on the operator's own domains, assessed alongside the portfolio.`
      : "Estate infrastructure: no open findings on the operator's own domains.";
  }

  // Impersonation kill-chain line, on BOTH profiles (client-facing external threat). Honest-empty => null.
  const imp = model.impersonation;
  const impersonationLine = imp.empty
    ? null
    : imp.scope === "client"
      ? `Impersonation: ${imp.domainCount} confirmed lookalike${imp.domainCount === 1 ? "" : "s"} of the brand, ${imp.armedCount} armed (weaponized or live). Observation-only; no score impact.`
      : `Impersonation across the book: ${imp.domainCount} confirmed lookalike${imp.domainCount === 1 ? "" : "s"}, ${imp.armedCount} armed, on ${imp.rollup.length} client${imp.rollup.length === 1 ? "" : "s"}. Observation-only; no score impact.`;

  // Credential-exposure lifecycle line (Phase 3.2), on BOTH profiles (client-facing breach assurance). Honest
  // states: proven-live and re-proven-closed distinct; a closure is never fabricated. Honest-empty => null.
  const ce = model.credentialExposure;
  const credentialExposureLine = ce.empty
    ? null
    : ce.scope === "client"
      ? `Credential exposure: ${ce.total} leaked-credential exposure${ce.total === 1 ? "" : "s"}; ${ce.provenLive} proven live, ${ce.closed} re-proven-closed, ${ce.unverified} unverified. Secret never stored; no score impact.`
      : `Credential exposure across the book: ${ce.total} exposure${ce.total === 1 ? "" : "s"}; ${ce.provenLive} proven live, ${ce.closed} re-proven-closed, on ${ce.rollup.length} client${ce.rollup.length === 1 ? "" : "s"}. Counts only; no score impact.`;

  // Adversary's-eye dossier line (Phase 3.3), on BOTH profiles. Honest confidence: a hypothesis path reads
  // lower-confidence (grounded, guard-capped), never a confirmed breach. Honest-empty => null.
  const dos = model.dossier;
  const dossierLine = dos.empty
    ? null
    : dos.scope === "client"
      ? dos.path
        ? `Adversary's-eye path in (${dos.path.confidence}${dos.path.confidence === "hypothesis" ? ", grounded but not a confirmed breach" : ""}): ${dos.path.title}. Every step traces to a real finding; no score impact.`
        : `Adversary's-eye view: ${dos.footprint.length} outside-in exposure${dos.footprint.length === 1 ? "" : "s"}, no single reasoned path in yet. No score impact.`
      : `Adversary's-eye portfolio: ${dos.rollup.length} client${dos.rollup.length === 1 ? "" : "s"} targeted, ${dos.sharedPatterns.length} shared-infrastructure pattern${dos.sharedPatterns.length === 1 ? "" : "s"}. Patterns cross, client data does not. No score impact.`;

  // Fleet immunity line (Phase 4.1), on BOTH profiles. Abstract class patterns only; never a source client.
  // Honest-empty => null.
  const fleet = model.fleetImmunity;
  const fleetLine = fleet.empty
    ? null
    : fleet.scope === "client"
      ? `Fleet immunity: checked against ${fleet.protections.length} circulating pattern${fleet.protections.length === 1 ? "" : "s"}, ${fleet.protections.filter((p) => p.matched).length} match your own exposure. Abstract classes only; no other client's data. No score impact.`
      : `Fleet immunity: ${fleet.circulating.length} abstract pattern class${fleet.circulating.length === 1 ? "" : "es"} circulating, ${fleet.coverage.clientsWithProtection} of ${fleet.coverage.totalClients} clients protected. Counts + classes only; no source client crosses. No score impact.`;

  // Trust Center line (Phase 5), on BOTH profiles. Relying-party framing; guard-clean (no certification/
  // guarantee/rating vocabulary). Honest-empty until an attestation is issued.
  const tc = model.trustCenter;
  const trustCenterLine = tc.attestationPresent
    ? `Trust Center: this posture is packaged as a self-contained bundle a relying party can re-verify with no Korrith account (${tc.proofsValid} of ${tc.proofsVerifiable} proofs replay valid); reliance language ${tc.relianceVersion}. An assessment; the Layer-1 score is surfaced as-is.`
    : `Trust Center: no attestation issued for this scope yet, so no shareable bundle (honest-empty). Reliance language ${tc.relianceVersion}.`;

  // Supply-chain assurance line (Phase 5.3), on BOTH profiles. Weakest-link floor; guard-clean; honest-empty => null.
  const sca = model.supplyChainAssurance;
  const supplyChainAssuranceLine = sca.empty
    ? null
    : `Supply-chain assurance: ${sca.linkCount} link${sca.linkCount === 1 ? "" : "s"} re-verified on their own cryptography; the chain is the weakest link (${sca.chainState}). An unattested link reads unavailable, never clean.${sca.scope === "estate" ? " Counts only; no single link crosses." : ""} No score impact.`;

  // Detection engineering line (Phase 4.3), on BOTH profiles. Authored INERT detections; honest-empty => null.
  const de = model.detectionEngineering;
  const detectionLine = de.empty
    ? null
    : `Detection engineering: ${de.detections.length} authored detection${de.detections.length === 1 ? "" : "s"} (${de.coverage.provenToCatch} proven-to-catch, ${de.coverage.gapOpen} gap-open) — every one a proposal, deployed to nothing (deployed:false). ${de.scope === "estate" ? "Fleet detections ownerless; no source client." : "Ownerless class rules; no other client named."} No score impact.`;

  return {
    scope: model.scope,
    name: model.name,
    scopeText: model.scopeText,
    assessmentDate: model.assessmentDate,
    reportId: model.reportId,
    preparedBy: model.preparedBy,
    footBrand: model.footBrand,
    footAssessment: model.footAssessment,
    // Argus authors the verdict (Part D): time-aware, business-weighted, optimized-remediation
    // aware, in the register for this scope. The one-pager reads the same authored verdict the
    // report leads with, so the two never diverge.
    verdict: model.verdict,
    pqcDeadlineClockLine,
    pqcReadinessLine,
    score: model.postureScore,
    grade: model.postureGrade,
    band: model.postureBand,
    trend: buildTrend(model),
    coverage: {
      domainsAssessed: model.domains.length,
      capabilitiesLive: model.capabilities.filter((cap) => cap.state === "live").length,
      lastSweep: model.assessmentDate,
      cadence: "Scheduled and on demand",
    },
    counts: c,
    totalFindings: total,
    priorities,
    nextActions,
    emergingThreats,
    anticipatedActions,
    assuranceLine: model.assurance.empty
      ? `Validated-exposure assurance: nothing actively validated yet (${model.assurance.detectedUnvalidated} detected-but-unvalidated, kept separate, never shown as proven).`
      : `Validated-exposure assurance: ${model.assurance.ledgerCount} proven exposure${model.assurance.ledgerCount === 1 ? "" : "s"}, ${(model.assurance.closedLoop.find((c) => c.state === "proven_closed")?.count ?? 0)} proven-closed; evidence chain ${model.assurance.chain.intact ? "intact" : "BROKEN"} (${model.assurance.chain.eventCount} event${model.assurance.chain.eventCount === 1 ? "" : "s"}).`,
    proofReplayLine: model.proofReplay.empty
      ? "Proof replay: no replayable proof yet (honestly empty, never a fabricated valid)."
      : `Proof replay: ${model.proofReplay.replayableCount} past proof${model.proofReplay.replayableCount === 1 ? "" : "s"} re-verifiable independently on their own cryptography (hash chain + Ed25519 signature vs a pinned key), ${model.proofReplay.sample.filter((s) => s.verdict === "valid").length}/${model.proofReplay.sample.length} sampled valid; the verdict is crypto-derived, not asserted.`,
    compliancePacksLine: `Compliance evidence packs (a mapping, not a certification): ${model.compliancePacks.frameworks.map((f) => `${f.framework} ${f.evidencedControls}/${f.totalControls}`).join(", ")}.`,
    unifiedHeadLine: model.unifiedView.empty ? null : `Unified exposure head: ${model.unifiedView.exploitableHeadLabel}.`,
    financialExposureLine: model.financialExposure.available
      ? `Financial exposure (a bounded estimate, not a prediction; moves no score): ${model.financialExposure.rangeLabel} range, expected ${model.financialExposure.expectedLabel} (${model.financialExposure.band} band), per ${model.financialExposure.sourceLabel}.`
      : `Financial exposure (a bounded estimate): ${model.financialExposure.reason}.`,
    remediationSummary: model.remediationPlan.empty ? null : model.remediationPlan.summary,
    kevLine,
    compliance,
    quantum,
    impersonationLine,
    credentialExposureLine,
    dossierLine,
    fleetLine,
    detectionLine,
    trustCenterLine,
    supplyChainAssuranceLine,
    operationalLine,
    clientsAtRisk,
    estateInfraLine,
    attackEmulationLine,
  };
}

// ---- renderer: one standalone A4 page, strictly one page by construction --------

function headMark(): string {
  return brandMarks().dark ? `<span class="kmark kmark-dark"></span>` : `<svg width="16" height="16" viewBox="0 0 48 48" fill="none"><path d="M24 3 L42 13 V35 L24 45 L6 35 V13 Z" stroke="var(--blue)" stroke-width="1.8" fill="none"/><circle cx="24" cy="24" r="9" stroke="var(--sub)" stroke-width="1.4" fill="none"/><circle cx="24" cy="24" r="3.4" fill="var(--cyan)"/></svg>`;
}

function brandStyle(): string {
  const m = brandMarks();
  if (!m.dark) return "";
  return `<style>.kmark{display:inline-block;width:16px;height:16px;background-image:url(${m.dark});background-size:contain;background-repeat:no-repeat;background-position:center}</style>`;
}

function sevTone(label: string): string {
  const w = sevWeight(label);
  return w >= 3 ? "var(--red)" : w === 2 ? "var(--amber)" : "var(--sub)";
}

function complianceTone(status: string): string {
  return status === "Mapped" ? "var(--green)" : status === "Partial" ? "var(--amber)" : "var(--faint)";
}

export function renderOnePagerHtml(model: ReportModel): string {
  const o = buildOnePager(model);
  const scoreTone = o.score == null ? "var(--faint)" : o.score >= 80 ? "var(--green)" : o.score >= 50 ? "var(--amber)" : "var(--red)";
  const trendArrow = o.trend.direction === "up" ? "▲" : o.trend.direction === "down" ? "▼" : o.trend.direction === "flat" ? "▬" : "·";
  const trendTone = o.trend.direction === "up" ? "var(--green)" : o.trend.direction === "down" ? "var(--red)" : "var(--sub)";

  const sevTiles = [
    { n: o.counts.critical, t: "Critical", tone: "var(--red)" },
    { n: o.counts.high, t: "High", tone: "var(--red)" },
    { n: o.counts.medium, t: "Medium", tone: "var(--amber)" },
    { n: o.counts.low, t: "Low", tone: "var(--blue)" },
    { n: o.counts.info, t: "Info", tone: "var(--faint)" },
  ]
    .map((s) => `<div class="sev"><div class="n" style="color:${s.tone}">${s.n}</div><div class="t">${s.t}</div></div>`)
    .join("");

  // LEAD LINE: one/two tight sentences -- posture (score / grade / trend) + the remediation action
  // headline, with the lead-finding honesty qualifier preserved (a curated exec doc must never start
  // overclaiming). The dense authored verdict paragraph (and its homoglyph-bypass detail) is
  // intentionally NOT rendered on the one-pager; the FULL report still leads with it. Real values only.
  const posture = `Posture ${o.score == null ? "n/a" : o.score}${o.grade ? `/${o.grade}` : ""} (${POSTURE_SCORE_LABEL}), ${o.trend.label}.`;
  // "detected, not validated" is grounded in the validated-exposure ledger: when nothing is actively
  // Layer-3 validated, the lead exposures are detected only, and the exec lead must say so.
  const nothingValidated = /nothing actively validated/i.test(o.assuranceLine);
  let leadAction = "";
  if (o.remediationSummary) {
    const a = o.remediationSummary.replace(/\s*\.?\s*$/, "");
    leadAction = nothingValidated ? ` ${a}; the lead exposures are detected, not Layer-3 validated.` : ` ${a}.`;
  } else if (nothingValidated) {
    leadAction = " The lead exposures are detected, not Layer-3 validated.";
  }
  const leadText = (posture + leadAction).trim();

  // Top priorities: the THREE highest-value distinct exposures (the full set is near-duplicate paths).
  const top3 = o.priorities.slice(0, 3);
  const prioritiesHtml = top3.length
    ? top3.map((p) => `<li><span class="pill" style="color:${sevTone(p.sevLabel)};border-color:${sevTone(p.sevLabel)}">${esc(p.sevLabel)}</span> ${esc(p.label)}</li>`).join("")
    : `<li class="muted">No prioritized exposure path or finding open this assessment.</li>`;

  // Recommended next actions: the TWO "act now" items -- an externally-active exploit on something in
  // scope leads when present, else the two cheapest-link remediations. Capped at two, tight.
  const actionItems: { text: string; actNow: boolean }[] = [
    ...o.emergingThreats.map((a) => ({ text: a, actNow: true })),
    ...o.nextActions.map((a) => ({ text: a, actNow: false })),
  ].slice(0, 2);
  let actionNum = 0;
  const actionsHtml = actionItems.length
    ? actionItems
        .map((a) => {
          if (a.actNow) return `<li><span class="pill" style="color:var(--red);border-color:var(--red)">act now</span> ${esc(a.text)}</li>`;
          actionNum += 1;
          return `<li><span class="num">${actionNum}</span> ${esc(a.text)}</li>`;
        })
        .join("")
    : `<li class="muted">No outstanding remediation; the next action is to re-sweep on cadence.</li>`;

  const complianceHtml = o.compliance.map((c) => `<div class="comp"><span class="cf">${esc(c.framework)}</span><span class="cs" style="color:${complianceTone(c.status)}">${esc(c.status)}</span></div>`).join("");

  // REMEDIATION-IMPACT BAND: one high-signal line filling the lower whitespace, from REAL numbers
  // ALREADY on this report -- the optimizer's fixes (items), the paths it actually closes, the total
  // paths, and the open-finding count. NO fabricated projected score is shown (the generator computes
  // none; a projection here would be exactly the dishonesty the product forbids). The closed/total is
  // the real set-cover result -- shown as-is (if it is 25 of 28, it says 25 of 28, never rounded up).
  // Honest framing: a remediation projection from the identified fixes, not a guarantee of zero risk.
  const rp = model.remediationPlan;
  const rpFixes = rp.items.length;
  const rpRemaining = rp.totalPaths - rp.pathsClosed;
  const impactBand =
    rp.empty || rp.totalPaths === 0 || rpFixes === 0
      ? ""
      : `<div class="impact" data-onepager-impact>
          <div class="impact-num">${rpFixes} ${rpFixes === 1 ? "fix closes" : "fixes close"} ${rp.pathsClosed} of ${rp.totalPaths} attack path${rp.totalPaths === 1 ? "" : "s"}.</div>
          <div class="impact-sub">${o.totalFindings} open finding${o.totalFindings === 1 ? "" : "s"} in scope; the ${rp.totalPaths} correlated attack path${rp.totalPaths === 1 ? "" : "s"} ${rp.totalPaths === 1 ? "collapses" : "collapse"} to ${rpRemaining} from the ${rpFixes} identified fix${rpFixes === 1 ? "" : "es"}. A remediation projection from those fixes, not a guarantee of zero risk.</div>
        </div>`;

  const body = `<section class="page" data-onepager data-report-section="one-pager" data-scope="${o.scope}">
    <div class="hdr">
      <div class="brand">${headMark()}<span class="bn">Korrith <span>/ Argus</span></span></div>
      <div class="ht">
        <div class="eyebrow">Executive one-pager</div>
        <div class="hname">${esc(o.name)}</div>
      </div>
      <div class="hmeta mono">${esc(o.scopeText)}<br>${esc(o.assessmentDate)} · ${esc(o.reportId)}</div>
    </div>

    <div class="verdict" data-onepager-verdict>${esc(leadText)}</div>

    <div class="top">
      <div class="score" data-onepager-score>
        <div class="sv" style="color:${scoreTone}">${o.score == null ? "n/a" : o.score}</div>
        <div class="sl">${esc(POSTURE_SCORE_LABEL)}${o.grade ? ` · grade ${esc(o.grade)}` : ""}</div>
        <div class="trend mono" style="color:${trendTone}">${trendArrow} ${esc(o.trend.label)}</div>
      </div>
      <div class="cov">
        <div class="h">Sweep coverage</div>
        <div class="covgrid">
          <div><b>${o.coverage.domainsAssessed}</b><span>domains assessed</span></div>
          <div><b>${o.coverage.capabilitiesLive}</b><span>capabilities live</span></div>
          <div><b class="mono">${esc(o.coverage.lastSweep)}</b><span>last sweep</span></div>
          <div><b>${esc(o.coverage.cadence)}</b><span>cadence</span></div>
        </div>
      </div>
      <div class="sevs">
        <div class="h">Findings at a glance</div>
        <div class="sevrow">${sevTiles}</div>
        <div class="muted" style="font-size:9px;margin-top:3px">${o.totalFindings} open ${o.totalFindings === 1 ? "finding" : "findings"} in scope</div>
      </div>
    </div>

    <div class="cols">
      <div class="block">
        <div class="h">Top priorities</div>
        <ul class="plist" data-onepager-priorities>${prioritiesHtml}</ul>
      </div>
      <div class="block">
        <div class="h">Recommended next actions</div>
        <ul class="alist" data-onepager-actions>${actionsHtml}</ul>
      </div>
    </div>

    <div class="block">
      <div class="h">Compliance snapshot <span class="muted" style="font-weight:400">readiness alignment from real findings, not a certification</span></div>
      <div class="comps" data-onepager-compliance>${complianceHtml}</div>
    </div>

    ${impactBand}

    <div class="foot mono">
      <span>${esc(o.footBrand)} · ${esc(o.footAssessment)} · Confidential</span>
      <span>For the named ${o.scope === "client" ? "client" : "operator"} only · values read from real checks, honest states where a check could not complete</span>
    </div>
  </section>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<link rel="icon" href="data:,">
<title>Korrith Executive One-Pager · ${esc(o.name)}</title>
<style>${STYLE}</style>
${brandStyle()}
</head>
<body data-onepager-ready="1">
${body}
</body>
</html>`;
}

// Single A4 page, light palette, compact. The page is exactly A4 with overflow
// clipped so the export is strictly one page by construction (no page breaks).
const STYLE = `
  :root{
    --panel:#ffffff; --line:rgba(20,30,55,0.12); --hair:rgba(20,30,55,0.06);
    --text:#101826; --sub:#56627a; --faint:#9aa3b4;
    --blue:#2563eb; --cyan:#0e9bb5; --green:#0c9568; --amber:#b06f06; --red:#d6454d;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  html,body{margin:0;padding:0;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  body{font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:var(--text);background:var(--panel)}
  .mono{font-family:'JetBrains Mono',ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  .muted{color:var(--faint)}
  /* Exactly one A4 page: a touch under 297mm with clipped overflow so sub-pixel
     rounding can never spill a second, blank page. */
  .page{width:210mm;height:296mm;background:var(--panel);margin:0 auto;padding:14mm 14mm 12mm;display:flex;flex-direction:column;gap:8px;overflow:hidden}
  @page{size:A4;margin:0}
  .hdr{display:flex;align-items:center;gap:14px;border-bottom:1.5px solid var(--text);padding-bottom:8px}
  .brand{display:flex;align-items:center;gap:7px}
  .brand .bn{font-weight:700;font-size:14px;letter-spacing:.01em}
  .brand .bn span{color:var(--cyan);font-weight:500}
  .ht{flex:1}
  .eyebrow{font-family:'JetBrains Mono',monospace;font-size:9px;letter-spacing:.14em;text-transform:uppercase;color:var(--blue)}
  .hname{font-size:17px;font-weight:700;margin-top:1px}
  .hmeta{font-size:8.5px;color:var(--faint);text-align:right;line-height:1.5}
  .verdict{font-size:13px;line-height:1.5;color:var(--text);font-weight:500;border-left:3px solid var(--cyan);padding:2px 0 2px 11px}
  .top{display:grid;grid-template-columns:150px 1fr 1.1fr;gap:10px}
  .score{border:1px solid var(--line);border-radius:8px;padding:9px 11px;display:flex;flex-direction:column;justify-content:center;gap:2px}
  .score .sv{font-family:'JetBrains Mono',monospace;font-size:42px;font-weight:600;line-height:1}
  .score .sl{font-size:9px;color:var(--sub)}
  .score .trend{font-size:9px;margin-top:3px}
  .cov,.sevs{border:1px solid var(--line);border-radius:8px;padding:9px 11px}
  .h{font-family:'JetBrains Mono',monospace;font-size:9.5px;letter-spacing:.05em;text-transform:uppercase;color:var(--sub);margin-bottom:6px}
  .covgrid{display:grid;grid-template-columns:1fr 1fr;gap:6px 10px}
  .covgrid div{display:flex;flex-direction:column}
  .covgrid b{font-size:14px;line-height:1.1}
  .covgrid span{font-size:8.5px;color:var(--faint)}
  .sevrow{display:flex;gap:6px}
  .sev{flex:1;border:1px solid var(--hair);border-radius:6px;padding:5px 0;text-align:center}
  .sev .n{font-family:'JetBrains Mono',monospace;font-size:18px;font-weight:600;line-height:1}
  .sev .t{font-size:8px;color:var(--faint);margin-top:2px}
  .cols{display:grid;grid-template-columns:1fr 1fr;gap:10px}
  .block{border:1px solid var(--line);border-radius:8px;padding:9px 11px}
  ul{list-style:none}
  .plist li,.alist li{font-size:10.5px;line-height:1.4;padding:3px 0;border-top:1px solid var(--hair);display:flex;gap:6px;align-items:baseline}
  .plist li:first-child,.alist li:first-child{border-top:none}
  .pill{font-family:'JetBrains Mono',monospace;font-size:8px;text-transform:uppercase;border:1px solid;border-radius:3px;padding:0 4px;flex:none;letter-spacing:.04em}
  .num{font-family:'JetBrains Mono',monospace;font-size:9px;color:#fff;background:var(--blue);border-radius:3px;width:14px;height:14px;display:inline-flex;align-items:center;justify-content:center;flex:none;margin-top:1px}
  .comps{display:grid;grid-template-columns:repeat(4,1fr);gap:6px}
  .comp{border:1px solid var(--hair);border-radius:6px;padding:5px 7px;display:flex;flex-direction:column;gap:2px}
  .comp .cf{font-size:9.5px;font-weight:600}
  .comp .cs{font-family:'JetBrains Mono',monospace;font-size:8.5px}
  .line{font-size:10.5px;line-height:1.5;color:var(--sub)}
  .car{display:flex;flex-wrap:wrap;gap:6px 12px;margin-bottom:5px}
  .carx{font-size:10px}
  /* Remediation-impact band: the closing punch. margin-top:auto here plus margin-top:auto on
     .foot splits the remaining vertical space, floating the band into the lower third with
     whitespace above and below it (the page stays one page; overflow is clipped). */
  .impact{margin-top:auto;border:1px solid rgba(37,99,235,0.30);border-radius:10px;background:rgba(37,99,235,0.05);padding:15px 18px;text-align:center}
  .impact-num{font-family:'JetBrains Mono',monospace;font-size:21px;font-weight:600;color:var(--text);line-height:1.25;letter-spacing:-.01em}
  .impact-sub{font-size:10px;color:var(--sub);line-height:1.5;margin-top:7px;max-width:150mm;margin-left:auto;margin-right:auto}
  .foot{margin-top:auto;display:flex;justify-content:space-between;gap:12px;border-top:1px solid var(--hair);padding-top:7px;font-size:7.5px;letter-spacing:.04em;color:var(--faint);text-transform:uppercase}
`;
