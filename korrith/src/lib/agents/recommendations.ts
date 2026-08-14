import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildArgusContext, type ArgusContext } from "@/lib/argus/context";
import { optimizeRemediation } from "@/lib/argus/remediation";
import { anticipatePaths, anticipatedGraph, type AnticipatedPath } from "@/lib/exposure-graph";
import { findingsWorthValidating } from "@/lib/agents/safe-validation";
import { credentialSurfacesWorthTesting } from "@/lib/agents/credential-validation";
import { proposeAttackPaths } from "@/lib/agents/attack-path-validation";
import { canRunActiveTest, type GateDecision } from "@/lib/agents/active-testing";
import { resolveTarget } from "@/lib/agents/safe-validation";
import { matchNewsToEstate } from "@/lib/agents/news-bridge";
import { matchKevToFindings, type KevOverlay } from "@/lib/agents/kev";
import { proposeEmulationPlan } from "@/lib/agents/adversary-emulation";
import { proposeThreatInformedPlan } from "@/lib/agents/threat-informed-emulation";
import { proposeExploitValidations } from "@/lib/agents/exploit-validation";
import { apiAuthEndpointsWorthValidating } from "@/lib/agents/api-security-scan";
import { exploitedNowForScope } from "@/lib/agents/exploited-now";
import { triageExploitability, codeFindingsWorthValidating, type ExploitabilityTier } from "@/lib/agents/exploitability-triage";
import { breachCredentialsWorthValidating } from "@/lib/agents/breach-data-validation";
import { incidentReportingReadiness } from "@/lib/agents/incident-reporting-readiness";
import { identityPathsWorthValidating } from "@/lib/agents/identity-attack-validation";
import { adPathsWorthValidating } from "@/lib/agents/ad-attack-paths";
import { proposeRansomwarePlaybook } from "@/lib/agents/ransomware-readiness";
import { buildThreatWeightedIntel, type ThreatWeightedIntel } from "@/lib/agents/threat-intel-fusion";

/*
 * Argus recommendations engine. Argus turns what it already SEES (the grounded sweep and
 * host-agent evidence) into a prioritized, forward-looking action list. It COMPOSES the existing
 * modules and reinvents nothing: buildArgusContext for grounded data access, optimizeRemediation for
 * the min fix set, businessWeight + longitudinal for ranking, the exposure graph for paths and
 * anticipation, and the existing propose functions for the active (gated) validations.
 *
 * SAFETY LINE (load-bearing): Argus PROPOSES, the gated engine EXECUTES. This engine NEVER runs an
 * active test. Every active item routes through canRunActiveTest (decision PREVIEW, audit off) and
 * renders the gate decision: ALLOWED hands off to the existing gated engine; DENIED shows the
 * precise reason and an "authorize to run" route. Anticipation reasons over the real exposure graph
 * only and walks nothing. The page recomputes from live grounded state on each load (the honest
 * learning loop): a completed validation, which already wrote a finding plus validation fields,
 * simply sharpens the next cycle. There is no stored model and no opaque scoring.
 */

export type RecRegister = "operator" | "client";
export type RecCategory = "remediate" | "assess" | "validate" | "anticipate";

// A gate decision PREVIEW for an active item (never an execution). Mirrors canRunActiveTest.
export type GatePreview = { allowed: boolean; reason: string; testType: string; target: string; environment: string };

export type RecAction =
  | { kind: "remediate"; findingId: string; pathsClosed: number }
  | { kind: "assess"; what: string; href: string }
  | { kind: "validate"; gate: GatePreview; findingId: string }
  | { kind: "anticipate-fix"; pathsBroken: number; findingId: string }
  | { kind: "anticipate-validate"; gate: GatePreview; findingId: string }
  // An "emerging threat, act now" bridge card: open the matched finding (the pre-emptive fix) and a
  // propose-only gated validation, exactly like the other active items. Carries the source link.
  | { kind: "emerging"; findingId: string; gate: GatePreview; sourceUrl: string };

export type Recommendation = {
  id: string;
  category: RecCategory;
  title: string;
  explanation: string; // register-appropriate (plain for a client, operator depth for the estate)
  derivedFrom: string[]; // grounding trace: real finding ids (and a coverage anchor for assess items)
  priority: number;
  priorityLabel: string;
  action: RecAction;
  anticipated?: boolean; // anticipate items are clearly a projection, never a confirmed finding
  emerging?: boolean; // a news-bridge "act now" card: an externally active threat on something you have
  knownExploited?: boolean; // the finding's CVE is on the CISA KEV catalog (priority overlay only)
  kevDeadline?: string | null; // the federal patch-deadline label (overdue / N days), or null
  exploitedNow?: boolean; // actively exploited right now (KEV / EPSS / active-news / live telemetry); top tier
  exploitedNowReasons?: string; // the composed signals that floated it (priority overlay only, never the score)
  triageTier?: ExploitabilityTier; // the proven-exploitability tier (proven > internet-reachable > ...)
  triageLabel?: string; // the honest tier label (only "proven" reads exploitable; others "detected, not validated")
};

export type RecommendationsModel = {
  scope: "estate" | "client";
  scopeLabel: string;
  register: RecRegister;
  remediateNow: Recommendation[];
  assessDeeper: Recommendation[];
  validate: Recommendation[];
  anticipate: Recommendation[];
  // Threat-weighted intelligence overlay (fusion + prediction + AI-speed): grounded, honest, ordering
  // only (it moves no score and no severity). Surfaced as its own section and used to rank ANTICIPATE.
  threatIntel: ThreatWeightedIntel;
  empty: boolean;
  generatedAt: string;
};

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };
const STALE_SWEEP_DAYS = 14;
const DAY_MS = 86_400_000;

function priorityOf(severity: Severity, ctx: ArgusContext, regressionBump = false): { priority: number; label: string } {
  const base = SEV_WEIGHT[severity];
  const weight = ctx.business.weight;
  const bump = regressionBump && ctx.longitudinal.regression.isRegression ? 1.15 : 1;
  const priority = Math.round(base * weight * bump * 100) / 100;
  const sevWord = severity.charAt(0).toUpperCase() + severity.slice(1);
  const label = ctx.business.weight > 1 ? `${sevWord} priority (${ctx.business.label})` : `${sevWord} priority`;
  return { priority, label };
}

// Resolve a finding to its reachable target and PREVIEW the gate decision (audit OFF: a preview must
// never write an audit row, and it never executes). Owned-staging-first: previews against staging.
async function gatePreview(orgId: string, insight: { entityType: string; entityId: string; sourceAgent: string; title: string }, testType: string, now: Date, targetOverride?: string): Promise<GatePreview> {
  const target = targetOverride ?? (await resolveTarget(orgId, insight)).target;
  const environment = "staging";
  const decision: GateDecision = await canRunActiveTest(orgId, { target, testType, environment }, { now, audit: false });
  return { allowed: decision.allowed, reason: decision.reason, testType, target, environment };
}

// Build the prioritized, forward-looking recommendations for a scope. Pure composition over the
// grounded context; the only side-effect-free gate previews never execute or audit.
export async function buildRecommendations(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<RecommendationsModel> {
  const now = opts.now ?? new Date();
  const ctx = await buildArgusContext(orgId, scope);
  const register: RecRegister = ctx.scope === "client" ? "client" : "operator";
  const findingById = new Map(ctx.findings.map((f) => [f.id, f]));

  // ---- 1) REMEDIATE NOW: the min fix set, cheapest-link-first (optimizeRemediation) ------------
  const plan = optimizeRemediation(ctx.exposure);
  const remediateNow: Recommendation[] = plan.items.slice(0, 8).map((it) => {
    const p = priorityOf(it.severity, ctx, true);
    const closes = it.pathsClosed.length;
    const explanation = register === "client"
      ? `Fixing ${it.title.toLowerCase()} closes ${closes === 1 ? "1 attack path" : `${closes} attack paths`} at once. ${it.remediation}`
      : `${it.title}: ${it.remediation} Cheapest-link-first, this closes ${closes} of ${plan.totalPaths} correlated path${plan.totalPaths === 1 ? "" : "s"} (cumulative ${it.cumulativePathsClosed}).`;
    return { id: `remediate:${it.findingId}`, category: "remediate", title: it.title, explanation, derivedFrom: [it.findingId], priority: p.priority, priorityLabel: p.label, action: { kind: "remediate", findingId: it.findingId, pathsClosed: closes } };
  });

  // ---- 2) ASSESS DEEPER: coverage-driven, honest-empty when coverage is complete ---------------
  const assessDeeper: Recommendation[] = [];
  // (a) host-linkage findings: a real "no assigned host" finding -> install the host agent. Grounded
  //     in that finding. Estate only (a client's host posture is its own roadmap, surfaced via (c)).
  if (register === "operator") {
    for (const f of ctx.findings.filter((f) => f.hostLinkage && f.security).slice(0, 4)) {
      const p = priorityOf(f.severity, ctx);
      assessDeeper.push({ id: `assess:host:${f.id}`, category: "assess", title: `Install a host agent to assess ${f.title}`, explanation: `Layer 2 is dark here: ${f.title}. Installing the Korrith host agent unlocks host posture (patch, configuration, malware, identity) so this surface is actually measured, not assumed.`, derivedFrom: [f.id], priority: p.priority, priorityLabel: p.label, action: { kind: "assess", what: "install-host-agent", href: "/host-agents" } });
    }
  }
  // (b) capabilities reading UNAVAILABLE: recommend what unlocks them. Grounded in the real coverage
  //     state (anchor coverage:<id>); honest, never a fabricated clean.
  for (const c of ctx.capabilities.filter((c) => c.state === "unavailable").slice(0, 4)) {
    assessDeeper.push({ id: `assess:cap:${c.id}`, category: "assess", title: `${c.name} reads unavailable`, explanation: register === "client" ? `${c.name} could not be assessed this cycle (${c.detail || "no data"}). ${c.via ? `It is delivered via ${c.via}.` : ""} Reconnecting it restores coverage.` : `${c.name} is unavailable (${c.detail || "no data"}). ${c.via ? `Source: ${c.via}. ` : ""}Restore the source to turn this from unavailable back to a live reading.`, derivedFrom: [`coverage:${c.id}`], priority: 30, priorityLabel: "Coverage", action: { kind: "assess", what: "restore-capability", href: "/cybersecurity" } });
  }
  // (c) stale sweep: the last recorded sweep in scope is older than the cadence. Grounded in the real
  //     SweepRun record; honest-absent when a sweep ran recently or none ever ran.
  const lastSweep = await prisma.sweepRun.findFirst({ where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId }, orderBy: { createdAt: "desc" }, select: { id: true, createdAt: true } });
  if (lastSweep) {
    const ageDays = Math.floor((now.getTime() - lastSweep.createdAt.getTime()) / DAY_MS);
    if (ageDays >= STALE_SWEEP_DAYS) {
      assessDeeper.push({ id: `assess:sweep:${lastSweep.id}`, category: "assess", title: `Re-sweep: the last sweep was ${ageDays} days ago`, explanation: register === "client" ? `Your last assessment ran ${ageDays} days ago. A fresh sweep keeps the picture current.` : `The last recorded sweep in scope ran ${ageDays} days ago (cadence is ${STALE_SWEEP_DAYS} days). Re-sweep to refresh the grounded state.`, derivedFrom: [`sweep:${lastSweep.id}`], priority: 25, priorityLabel: "Coverage", action: { kind: "assess", what: "re-sweep", href: "/cybersecurity" } });
    }
  }
  // (d) CIRCIA / EO incident-reporting readiness: where REAL validated findings would implicate a
  //     reporting obligation, surface a reporting-readiness item. A readiness lens only, NEVER a legal
  //     determination; grounded in the validated ledger; honest-unknown until the covered-entity flag is
  //     set. It moves no posture score.
  {
    const irr = await incidentReportingReadiness(orgId, scope, { now });
    if (!irr.empty && irr.obligations.length > 0) {
      const lead = irr.obligations[0];
      assessDeeper.push({
        id: `assess:incident-reporting:${scope.kind === "client" ? scope.clientId : "estate"}`,
        category: "assess",
        title: `Incident-reporting readiness (CIRCIA / EO): ${irr.validatedCount} validated finding${irr.validatedCount === 1 ? "" : "s"}`,
        explanation: `${irr.applicabilityLabel}. If a validated exposure became a confirmed reportable incident, a ${lead.framework} obligation (${lead.clockHours}h clock) could apply${irr.ransomwareImplicated ? ", and a 24h ransom-payment report if a payment were made" : ""}. This is a readiness lens, NOT a legal determination or legal advice; route reporting decisions to counsel. It moves no posture score.`,
        derivedFrom: dedupeReal(irr.obligations.map((o) => o.findingId), ctx.findingIds),
        priority: 28,
        priorityLabel: "Reporting readiness",
        action: { kind: "assess", what: "incident-reporting-readiness", href: "/cybersecurity" },
      });
    }
  }

  // ---- 3) VALIDATE (active, PROPOSE-ONLY, gated): from the three propose functions -------------
  const [reachCands, credCands, pathCands] = await Promise.all([
    findingsWorthValidating(orgId, scope, 6),
    credentialSurfacesWorthTesting(orgId, scope, 6),
    proposeAttackPaths(orgId, scope, 4),
  ]);
  const validate: Recommendation[] = [];
  // Reachability validations (Phase 2).
  for (const c of reachCands) {
    const f = findingById.get(c.id);
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "safe-validation", now);
    const p = priorityOf(f.severity, ctx);
    validate.push(validateRec(`validate:reach:${c.id}`, `Validate reachability: ${c.title}`, c.reason, c.id, gate, p, register, "non-destructive reachability"));
  }
  // Credential / access validations (Phase 3).
  for (const c of credCands) {
    const f = findingById.get(c.id);
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "credential-validation", now);
    const p = priorityOf(f.severity, ctx);
    validate.push(validateRec(`validate:cred:${c.id}`, `Validate credentials and access: ${c.title}`, c.reason, c.id, gate, p, register, "lockout-aware credential/access"));
  }
  // API auth / BOLA / IDOR validations (Layer 3 handoff from api-security-scan): a discovered
  // authenticated API endpoint is proposed for a gated active auth/BOLA validation, exactly like every
  // other propose-only Layer 3 item. DENIED without an active authorization; Argus never runs it.
  for (const c of await apiAuthEndpointsWorthValidating(orgId, scope, 6)) {
    const f = findingById.get(c.id);
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "api-auth-validation", now);
    const p = priorityOf(f.severity, ctx);
    validate.push(validateRec(`validate:api:${c.id}`, `Validate API authorization (auth / BOLA / IDOR): ${c.title}`, c.reason, c.id, gate, p, register, "gated, propose-only auth/BOLA"));
  }
  // Code-exploitability validations (Layer 3 handoff from the exploitability triage): a high-tier but
  // UNVALIDATED code finding (internet-reachable, or KEV/exploited-now) is proposed for a gated Layer 3
  // exploit validation, exactly like every other propose-only Layer 3 item. Proving it promotes it to the
  // proven tier and into the assurance ledger. DENIED without an active authorization; Argus never runs it.
  for (const c of await codeFindingsWorthValidating(orgId, scope, { now }, 6)) {
    const f = findingById.get(c.id);
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "code-exploit-validation", now);
    const p = priorityOf(f.severity, ctx, true);
    validate.push(validateRec(`validate:code:${c.id}`, `Validate exploitability (Layer 3): ${c.title}`, c.reason, c.id, gate, p, register, "gated, propose-only code-exploit"));
  }
  // Breach-data validation (Layer 3 handoff from breach-exposure): a leaked credential for the client's
  // own asset is proposed for a gated, lockout-aware credential validation, exactly like every other
  // propose-only Layer 3 item. The gate previews against the client's authorized asset; DENIED without an
  // active authorization. Proving it (ALLOWED, accepted) promotes it to a proven exposed-credential
  // finding. The secret is received transiently at test time and never stored; Argus never runs this.
  for (const c of await breachCredentialsWorthValidating(orgId, scope, 6)) {
    const f = findingById.get(c.id);
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "credential-validation", now, c.asset);
    const p = priorityOf(f.severity, ctx, true);
    validate.push(validateRec(`validate:breach:${c.id}`, `Validate leaked credential (Layer 3, gated): ${c.title}`, c.reason, c.id, gate, p, register, "gated, lockout-aware credential validation"));
  }
  // Attack-path validations (Phase 4): gate on the first hop's target.
  for (const c of pathCands) {
    const firstId = c.findingIds[0];
    const f = firstId ? findingById.get(firstId) : undefined;
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "attack-path-validation", now);
    const sev = c.severity;
    const p = priorityOf(sev, ctx);
    validate.push(validateRec(`validate:path:${c.id}`, `Validate the attack path: ${c.title}`, `${c.hopReasons.join(" -> ")}`, firstId!, gate, p, register, "composed, gated, hop-by-hop"));
  }
  // Identity-first attack validations: an identity attack path (MFA-not-enforced on a reachable privileged
  // account) is proposed for a gated, hop-by-hop identity validation through the existing attack-path cage,
  // exactly like every other propose-only Layer 3 item. The gate previews on the first hop; DENIED without
  // an active authorization. Confirmed traversable promotes to a proven identity exposure. Argus never runs it.
  for (const c of await identityPathsWorthValidating(orgId, scope, 4)) {
    const firstId = c.findingIds[0];
    const f = firstId ? findingById.get(firstId) : undefined;
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "attack-path-validation", now);
    const p = priorityOf(c.severity, ctx, true);
    validate.push(validateRec(`validate:identity:${c.id}`, `Validate the identity attack path (Layer 3, gated): ${c.title}`, c.reason, firstId!, gate, p, register, "identity-first, gated, hop-by-hop, benign"));
  }
  // AD attack-path validations: an Active Directory privilege-escalation path (a reachable foothold
  // chaining into an AD priv-esc exposure toward Domain Admin) is proposed for a gated, hop-by-hop
  // validation through the existing attack-path cage, exactly like every other propose-only Layer 3
  // item. The gate previews on the first hop; DENIED without an active authorization. A path is never
  // asserted exploited without a validated hop. Argus never runs it.
  for (const c of await adPathsWorthValidating(orgId, scope, 4)) {
    const firstId = c.findingIds[0];
    const f = firstId ? findingById.get(firstId) : undefined;
    if (!f) continue;
    const gate = await gatePreview(orgId, f, "attack-path-validation", now);
    const p = priorityOf(c.severity, ctx, true);
    validate.push(validateRec(`validate:ad-path:${c.id}`, `Validate the AD attack path (Layer 3, gated): ${c.title}`, c.reason, firstId!, gate, p, register, "AD privilege-escalation, gated, hop-by-hop, benign"));
  }
  // Adversary-emulation plans (Phase 5): PROPOSE-ONLY and gated, exactly like every other active item.
  // The plan's first step is gated as a decision preview; nothing emulates from this page. Operator
  // surfaces only (a client register never proposes an autonomous emulation plan).
  if (register === "operator") {
    // Threat-informed plans lead (actor-attributed); fall back to the generic exposure-grounded plans
    // when no active actor maps to a confirmed exposure. Both are PROPOSE-ONLY and gated previews.
    const threatPlans = await proposeThreatInformedPlan(orgId, scope, { context: ctx, now });
    const plans = threatPlans.length ? threatPlans : await proposeEmulationPlan(orgId, scope, { context: ctx, now });
    for (const plan of plans) {
      const first = plan.steps[0];
      const f = first ? findingById.get(first.findingId) : undefined;
      if (!first || !f) continue;
      const gate = await gatePreview(orgId, f, "adversary-emulation", now);
      const p = priorityOf(f.severity, ctx, true);
      const actorNames = first.actors?.map((a) => a.name).join(", ");
      const title = actorNames ? `Emulate (ATT&CK ${first.technique.techniqueId}, used by ${actorNames}): ${plan.title}` : `Emulate (ATT&CK ${first.technique.techniqueId}): ${plan.title}`;
      validate.push(validateRec(`validate:emulation:${plan.id}`, title, `${plan.steps.map((s) => s.technique.techniqueId).join(" -> ")} over confirmed exposures, staging only${actorNames ? ` (active actors: ${actorNames})` : ""}`, first.findingId, gate, p, register, "autonomous, contained, benign-proof-only adversary emulation"));
      // Control-and-detection validation (purple team): the SAME gated, staging-only, benign-proof-only
      // emulation, with a detection-telemetry check per emulated technique (detected / not-detected /
      // unavailable). Operator-only; the gate previews on the same first step; nothing runs from here. A
      // not-detected is only ever recorded after a real telemetry source is checked (never a fabricated gap).
      validate.push(validateRec(`validate:detection:${plan.id}`, `Control & detection (purple team) validation (Layer 3, gated): ${plan.title}`, `emulate ${plan.steps.map((s) => s.technique.techniqueId).join(" -> ")} benign in staging, then check detection telemetry per technique (detected / not-detected / unavailable; a gap is recorded only after a source is checked)`, first.findingId, gate, p, register, "purple-team, gated, benign-proof-only, detection-validated"));
    }
    // Exploit validations of already-found outdated/known-vuln components: PROPOSE-ONLY and gated, to
    // confirm a known-vulnerable component is genuinely exploitable (separate a real risk from a false
    // positive), staging only. No offense; the exploit primitive lives only in the injected engine.
    const exploitItems = await proposeExploitValidations(orgId, scope, { context: ctx, now });
    for (const it of exploitItems) {
      const f = findingById.get(it.findingId);
      if (!f) continue;
      const gate = await gatePreview(orgId, f, "exploit-validation", now);
      const p = priorityOf(it.severity, ctx, true);
      validate.push(validateRec(`validate:exploit:${it.findingId}`, `Validate exploitability: ${it.component ?? "outdated component"}${it.cveId ? ` (${it.cveId})` : ""}`, `${it.rationale}`, it.findingId, gate, p, register, "contained, benign-proof-only exploit validation of an outdated component"));
    }
    // Safe ransomware-scenario simulation (ransomware-readiness): over a confirmed exposure, Argus PROPOSES
    // a benign, staging-only emulation of the ransomware impact PATH (exfil reachable + EDR killable) using
    // ATT&CK technique REFERENCES only, exactly like every other propose-only Layer 3 item. PROPOSE-ONLY and
    // gated: the first step is a decision preview; nothing emulates here. The plan STOPS at the destructive
    // boundary and NEVER encrypts, exfiltrates or destroys (no such primitive exists in the repo); benign
    // markers only. DENIED without an active authorization; the gated engine is staging-only. Argus never runs it.
    const ransomwarePlan = await proposeRansomwarePlaybook(orgId, scope, { now });
    if (ransomwarePlan && ransomwarePlan.steps.length > 0) {
      const first = ransomwarePlan.steps[0]!;
      const f = findingById.get(first.findingId);
      if (f) {
        const gate = await gatePreview(orgId, f, "adversary-emulation", now);
        const p = priorityOf(f.severity, ctx, true);
        validate.push(validateRec(`validate:ransomware:${ransomwarePlan.id}`, `Ransomware-readiness (safe, gated): ${ransomwarePlan.title}`, `${ransomwarePlan.steps.map((s) => s.technique.techniqueId).join(" -> ")} over a confirmed exposure, staging only, benign-proof-only, stopping at the destructive boundary (the exfil, the EDR kill and any encryption are NEVER performed)`, first.findingId, gate, p, register, "benign-proof-only, staging-only ransomware-readiness simulation that STOPS at the destructive boundary"));
      }
    }
  }

  // ---- 4) ANTICIPATE (2 to 3 steps ahead): walk the real graph forward from confirmed footholds -
  const confirmedRows = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live" }, select: { id: true } });
  const confirmedIds = new Set(confirmedRows.map((r) => r.id).filter((id) => ctx.findingIds.has(id)));
  const anticipatedPaths = anticipatePaths(ctx.exposure, confirmedIds, 3);
  const anticipate: Recommendation[] = [];
  if (anticipatedPaths.length) {
    // (a) the single cheapest pre-emptive fix that breaks the most anticipated paths (min-cut over
    //     the anticipated path set, reusing optimizeRemediation).
    const antPlan = optimizeRemediation(anticipatedGraph(ctx.exposure, anticipatedPaths));
    const topFix = antPlan.items[0];
    if (topFix) {
      const p = priorityOf(topFix.severity, ctx, true);
      anticipate.push({ id: `anticipate:fix:${topFix.findingId}`, category: "anticipate", title: `Pre-emptive fix: ${topFix.title}`, explanation: register === "client" ? `Looking 2 to 3 steps ahead, fixing ${topFix.title.toLowerCase()} now would break ${topFix.pathsClosed.length === 1 ? "the most likely next move" : `${topFix.pathsClosed.length} likely next moves`} before an attacker can take them. This is anticipated, not yet happening.` : `Anticipated (projection over the real graph, not confirmed): ${topFix.title} sits on ${topFix.pathsClosed.length} of ${antPlan.totalPaths} projected pivot path${antPlan.totalPaths === 1 ? "" : "s"}. The single cheapest pre-emptive cut. ${topFix.remediation}`, derivedFrom: dedupeReal([topFix.findingId, ...anticipatedPaths.flatMap((a) => a.findingIds)], ctx.findingIds), priority: p.priority, priorityLabel: p.label, action: { kind: "anticipate-fix", pathsBroken: topFix.pathsClosed.length, findingId: topFix.findingId }, anticipated: true });
    }
    // (b) the ONE validation that would confirm or rule out the next hop (propose-only, gated).
    const withNext = anticipatedPaths.find((a) => a.nextHopFindingId && findingById.has(a.nextHopFindingId));
    if (withNext && withNext.nextHopFindingId) {
      const f = findingById.get(withNext.nextHopFindingId)!;
      const gate = await gatePreview(orgId, f, "safe-validation", now);
      const p = priorityOf(f.severity, ctx);
      anticipate.push({ id: `anticipate:validate:${withNext.nextHopFindingId}`, category: "anticipate", title: `Confirm or rule out the next hop: ${f.title}`, explanation: register === "client" ? `One safe, authorized check would tell us whether the next step toward ${withNext.endTarget} is actually open. Argus proposes it; it runs only if you authorize it.` : `Anticipated next hop toward ${withNext.endTarget}. One gated reachability validation would confirm or rule it out. Propose-only: ${gate.allowed ? "an authorization covers this target" : gate.reason}.`, derivedFrom: dedupeReal([withNext.startConfirmedFindingId, withNext.nextHopFindingId], ctx.findingIds), priority: p.priority, priorityLabel: p.label, action: { kind: "anticipate-validate", gate, findingId: withNext.nextHopFindingId }, anticipated: true });
    }
  }

  // News bridge: "Emerging threat, act now" cards. When the outside world is actively exploiting
  // something this scope ACTUALLY HAS (a real CVE/component/confirmed-exposure match), raise it as the
  // highest-priority anticipation, ranked ABOVE the ordinary anticipated items. Propose-only and
  // gated like every other active item; grounded in BOTH the matched finding and the news item.
  const bridges = await matchNewsToEstate(orgId, scope, { context: ctx, now });
  const emergingCards: Recommendation[] = [];
  for (const b of bridges) {
    const f = findingById.get(b.findingId);
    const gate = f ? await gatePreview(orgId, f, "safe-validation", now) : { allowed: false, reason: "finding not in scope", testType: "safe-validation", target: b.host, environment: "staging" };
    const p = priorityOf(b.severity, ctx, true);
    emergingCards.push({
      id: `emerging:${b.findingId}:${b.news.id}`,
      category: "anticipate",
      title: `Emerging threat, act now: ${b.findingTitle}`,
      explanation: `${b.explanation} Source: ${b.news.sourceName} (${b.news.publishedAt.toISOString().slice(0, 10)}).`,
      derivedFrom: b.derivedFrom,
      priority: p.priority + 1000, // an externally active exploit on something you have leads everything
      priorityLabel: `Emerging threat (${b.matchKind === "cve" ? b.matchedOn : b.matchKind})`,
      action: { kind: "emerging", findingId: b.findingId, gate, sourceUrl: b.news.sourceUrl },
      anticipated: true,
      emerging: true,
    });
  }
  // Threat-weighted intelligence overlay (fusion + prediction + AI-speed). Grounded ordering only; it
  // moves no score and no severity. It RANKS the anticipate cards by threat-weight and contributes the
  // PREDICTED next-move cards (anticipated, propose-only and gated like the existing items).
  const threatIntel = await buildThreatWeightedIntel(orgId, scope, { context: ctx, now });
  const weightOf = (r: Recommendation): number => r.derivedFrom.reduce((s, id) => s + (threatIntel.weightByFinding[id] ?? 0), 0);
  const predictedCards: Recommendation[] = [];
  for (const pm of threatIntel.predictions.slice(0, 3)) {
    const f = pm.nextHopFindingId ? findingById.get(pm.nextHopFindingId) : undefined;
    const gate = f ? await gatePreview(orgId, f, "safe-validation", now) : { allowed: false, reason: "no next hop in scope", testType: "safe-validation", target: pm.endTarget, environment: "staging" };
    predictedCards.push({
      id: pm.id,
      category: "anticipate",
      title: pm.title,
      explanation: register === "client" ? `Argus predicts this is the likely next move toward ${pm.endTarget}. It is anticipated, not happening; one authorized check would confirm or rule out the next step.` : `${pm.rationale} Threat-weight ${pm.threatWeight}. One gated reachability validation would confirm or rule out the next hop. Propose-only: ${gate.allowed ? "an authorization covers this target" : gate.reason}.`,
      derivedFrom: dedupeReal(pm.derivedFrom, ctx.findingIds),
      priority: 500 + pm.threatWeight,
      priorityLabel: `Predicted (threat-weight ${pm.threatWeight})`,
      action: f ? { kind: "anticipate-validate", gate, findingId: pm.nextHopFindingId! } : { kind: "anticipate-fix", pathsBroken: pm.findingIds.length, findingId: pm.findingIds[0] ?? pm.id },
      anticipated: true,
    });
  }
  // Emerging "act now" cards lead, then predicted moves, then the ordinary anticipated items; within
  // each, threat-weight orders. Emerging stays first (it is active right now).
  const anticipateAll = [...emergingCards, ...predictedCards, ...anticipate].sort((a, b) => Number(!!b.emerging) - Number(!!a.emerging) || weightOf(b) - weightOf(a) || b.priority - a.priority || a.id.localeCompare(b.id));

  // KEV overlay (CISA Known Exploited Vulnerabilities): a finding whose CVE is on the catalog is
  // known-exploited and ranks UP in Remediate now, tagged with the federal patch deadline. Priority
  // overlay only, never the score. The deadline clock orders them: overdue first, then soonest due.
  const kevOverlays = await matchKevToFindings(orgId, scope, { now });
  const kevByFinding = new Map(kevOverlays.map((k) => [k.findingId, k]));
  const kevLabel = (k: KevOverlay): string => (k.deadline ? (k.deadline.overdue ? `federal deadline OVERDUE since ${k.dueDate?.toISOString().slice(0, 10)}` : `federal deadline in ${k.deadline.daysToDue} day${k.deadline.daysToDue === 1 ? "" : "s"} (${k.dueDate?.toISOString().slice(0, 10)})`) : "on the CISA KEV catalog (no due-date)");
  // Tag existing remediate items that are KEV-flagged.
  for (const r of remediateNow) {
    const k = kevByFinding.get(r.action.kind === "remediate" ? r.action.findingId : "");
    if (k) { r.knownExploited = true; r.kevDeadline = kevLabel(k); r.priorityLabel = `Known-exploited (CISA KEV) · ${r.priorityLabel}`; }
  }
  // Add KEV-flagged findings not already in the fix set as their own remediate items.
  for (const k of kevOverlays) {
    if (remediateNow.some((r) => r.action.kind === "remediate" && r.action.findingId === k.findingId)) continue;
    const f = findingById.get(k.findingId);
    if (!f) continue;
    remediateNow.push({
      id: `remediate:kev:${k.findingId}`,
      category: "remediate",
      title: `Known-exploited: ${f.title}`,
      explanation: register === "client"
        ? `${k.cveId} is on the US CISA Known Exploited Vulnerabilities catalog (confirmed exploited in the wild)${k.knownRansomwareUse ? ", with known ransomware use" : ""}. ${kevLabel(k)}. Patch it now.`
        : `${k.cveId} is confirmed exploited in the wild (CISA KEV)${k.knownRansomwareUse ? ", known ransomware use" : ""}. ${kevLabel(k)}. This is the highest-priority class of finding; patch or remove the component now.`,
      derivedFrom: dedupeReal([k.findingId], ctx.findingIds),
      priority: 2000,
      priorityLabel: `Known-exploited (CISA KEV)`,
      action: { kind: "remediate", findingId: k.findingId, pathsClosed: 0 },
      knownExploited: true,
      kevDeadline: kevLabel(k),
    });
  }

  // EXPLOITED-NOW tier (composes KEV + EPSS + active-exploitation news + live telemetry): findings whose
  // vulnerability is being actively exploited RIGHT NOW float ABOVE the normal Remediate-now ordering.
  // Reprioritization ONLY: it moves no posture score and no severity. Grounded: only a real CVE-to-signal
  // match. The default providers compose KEV + active-news (stored, offline); EPSS and live telemetry are
  // injectable and read honest-unavailable until wired at deploy.
  const exploited = await exploitedNowForScope(orgId, scope, { now });
  const exploitedByFinding = new Map(exploited.items.map((i) => [i.findingId, i]));
  for (const r of remediateNow) {
    const x = exploitedByFinding.get(r.action.kind === "remediate" ? r.action.findingId : "");
    if (x) { r.exploitedNow = true; r.exploitedNowReasons = x.reasons.join("; "); if (!/Exploited now/i.test(r.priorityLabel)) r.priorityLabel = `Exploited now · ${r.priorityLabel}`; }
  }
  // Add exploited-now findings not already in the fix set as their own top-tier remediate cards.
  for (const x of exploited.items) {
    if (remediateNow.some((r) => r.action.kind === "remediate" && r.action.findingId === x.findingId)) continue;
    remediateNow.push({
      id: `remediate:exploited:${x.findingId}`,
      category: "remediate",
      title: `Exploited now: ${x.title}`,
      explanation: register === "client"
        ? `${x.cveId} is being actively exploited right now (${x.reasons.join("; ")}). This is the highest-urgency class of finding; remediate it immediately. This reprioritization does not change your posture score.`
        : `${x.cveId} is actively exploited right now (${x.reasons.join("; ")}). Float to the top of the queue and remediate or remove it now. Reprioritization only; it moves no score.`,
      derivedFrom: dedupeReal([x.findingId], ctx.findingIds),
      priority: 3000,
      priorityLabel: `Exploited now`,
      action: { kind: "remediate", findingId: x.findingId, pathsClosed: 0 },
      exploitedNow: true,
      exploitedNowReasons: x.reasons.join("; "),
      knownExploited: x.signals.includes("kev") || undefined,
    });
  }

  // PROVEN-EXPLOITABILITY TRIAGE: the unified head ordering across code, runtime and external silos. Tag
  // every remediate item with its triage tier (proven > internet-reachable > actively-exploited >
  // reachable-in-code > unreachable), HONESTLY labelled (only Layer 3 reads "proven exploitable"; the rest
  // read "detected, not validated" with their basis). Priority overlay only; it moves no score, no
  // severity, and never double-counts (the finding stays one finding; this only labels and reorders).
  const triage = await triageExploitability(orgId, scope, { now });
  const triageByFinding = new Map(triage.items.map((i) => [i.findingId, i]));
  const TIER_RANK: Record<ExploitabilityTier, number> = { proven: 5, "internet-reachable": 4, "actively-exploited": 3, "reachable-in-code": 2, unreachable: 1 };
  for (const r of remediateNow) {
    const t = triageByFinding.get(r.action.kind === "remediate" ? r.action.findingId : "");
    if (t) { r.triageTier = t.tier; r.triageLabel = t.tierLabel; }
  }
  const triageRank = (r: Recommendation): number => (r.triageTier ? TIER_RANK[r.triageTier] : 0);

  const sortByPriority = (a: Recommendation, b: Recommendation) => b.priority - a.priority || a.id.localeCompare(b.id);
  // KEV-flagged items lead Remediate now, ordered by the deadline clock (overdue / soonest due first).
  const kevRank = (r: Recommendation): number => {
    const k = kevByFinding.get(r.action.kind === "remediate" ? r.action.findingId : "");
    return k ? (k.deadline ? k.deadline.daysToDue : 1_000_000) : 2_000_000;
  };
  // Proven-exploitability triage leads the whole tier (proven Layer 3 first, then internet-reachable,
  // then actively-exploited), then exploited-now, then KEV deadline ordering, then priority. Reordering
  // only; it changes no severity and no score.
  remediateNow.sort((a, b) => triageRank(b) - triageRank(a) || Number(!!b.exploitedNow) - Number(!!a.exploitedNow) || Number(!!b.knownExploited) - Number(!!a.knownExploited) || kevRank(a) - kevRank(b) || b.priority - a.priority || a.id.localeCompare(b.id));
  validate.sort(sortByPriority);
  const empty = remediateNow.length === 0 && assessDeeper.length === 0 && validate.length === 0 && anticipateAll.length === 0;

  return { scope: ctx.scope, scopeLabel: ctx.scopeLabel, register, remediateNow, assessDeeper, validate, anticipate: anticipateAll, threatIntel, empty, generatedAt: now.toISOString() };
}

function validateRec(id: string, title: string, reason: string, findingId: string, gate: GatePreview, p: { priority: number; label: string }, register: RecRegister, method: string): Recommendation {
  const explanation = register === "client"
    ? `Argus proposes a ${method} check on your own authorized scope. ${gate.allowed ? "An authorization covers it, so it can run now." : "It will run only once an authorization covers it."}`
    : `${reason}. ${gate.allowed ? `ALLOWED: ${gate.reason}.` : `DENIED: ${gate.reason}.`} Propose-only: Argus never runs this; the gated engine does, only on ALLOWED.`;
  return { id, category: "validate", title, explanation, derivedFrom: [findingId], priority: p.priority, priorityLabel: p.label, action: { kind: "validate", gate, findingId } };
}

// Keep only the real finding ids (drop coverage/sweep anchors and anything outside scope), deduped.
function dedupeReal(ids: string[], real: Set<string>): string[] {
  return [...new Set(ids.filter((id) => real.has(id)))];
}
