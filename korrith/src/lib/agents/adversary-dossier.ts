import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { Scope } from "@/lib/report/model";
import { buildArgusContext, type ArgusContext } from "@/lib/argus/context";
import { isCodeSignal, guardCodeAmplification, capSeverity } from "@/lib/argus/amplification-guard";
import { BREACH_AGENT } from "@/lib/agents/breach-exposure";
import { IMPERSONATION_AGENT } from "@/lib/agents/brand-impersonation-scan";
import { credentialExposureLifecycleForScope } from "@/lib/agents/breach-data-validation";
import { impersonationKillChainForScope } from "@/lib/agents/brand-impersonation-scan";

/*
 * Phase 3.3 -- the adversary's-eye DOSSIER. It composes the real outside-in signal (exposed services and
 * attack-surface, leaked/breach credentials from 3.2, lookalike impersonation from 3.1) into one attacker's-eye
 * view, and lets Argus reason the most likely PATH IN -- entirely by COMPOSITION over already-collected signal.
 * It rebuilds no signal source and adds no offensive primitive.
 *
 * GROUNDED BY CONSTRUCTION (load-bearing): every element of the dossier and every step of the reasoned path is
 * built FROM a real finding and carries the real finding id(s) it derives from. The grounding spine is the
 * canonical Argus context (buildArgusContext), whose findingIds set is the authoritative allow-list; nothing
 * here emits an element that is not built from a finding in that set. dossierGroundingViolations() re-proves it.
 *
 * ANTI-AMPLIFICATION (load-bearing): the reasoned path's severity is BOUNDED by the existing amplification-guard.
 * A code-signal step is delegated to guardCodeAmplification directly; an outside-in step composes the SAME
 * discipline (capSeverity + the same corroboration model). Corroboration = a gated Layer 3 validation that
 * PROVED it (validationStatus confirmed_live / emulated_benign_proof -- which is exactly how a 3.2 breach
 * credential becomes proven-live), OR the exposure graph's own guard-bounded high/critical rating for that
 * finding. An UN-corroborated path is a HYPOTHESIS grounded in real exposure -- severity capped to the
 * non-severe tier, confidence "hypothesis", NEVER a confirmed-breach narrative. Argus cannot escalate past
 * what corroborating evidence supports; adding real corroboration is what escalates it.
 *
 * HONEST-EMPTY: if there is not enough real signal to reason a path, the dossier says so and invents nothing.
 * VALIDATION-GATED: the dossier only PROPOSES a validation of the reasoned path; running it routes through the
 * governor (canRunActiveTest via the existing attack-path validator), operate-gated separately.
 * SCORE-SAFE: pure composition/assessment; it moves no posture score.
 */

// The confidence in a reasoned path, ordered. "proven" = a gated Layer 3 proof stands under it;
// "corroborated" = the guard-bounded exposure graph rates it a real high/critical path; "hypothesis" = a
// grounded-but-uncorroborated possibility (capped, never a confirmed breach).
export type PathConfidence = "proven" | "corroborated" | "hypothesis";
const CONF_RANK: Record<PathConfidence, number> = { hypothesis: 0, corroborated: 1, proven: 2 };
const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export type EntryVectorKind = "exposed-service" | "leaked-credential" | "impersonation";

// One grounded element of the external footprint -- a way in an attacker can see, traced to a real finding.
export type DossierEntryVector = {
  kind: EntryVectorKind;
  label: string; // client-safe (asset/finding title); never a secret or fingerprint
  findingIds: string[]; // GROUNDING: real finding ids, all in the context's allow-list
  severity: Severity; // the finding's own (unchanged) grounded severity
  confidence: PathConfidence;
  note: string; // honest one-liner; never a scare when uncorroborated
};

export type ReasonedPathStep = { text: string; findingIds: string[] };

// The reasoned "most likely path in": grounded, guard-bounded. null when there is not enough real signal.
export type ReasonedPath = {
  title: string;
  steps: ReasonedPathStep[]; // each step grounded to real finding(s)
  severity: Severity; // GUARD-BOUNDED: capped to non-severe while the path is only a hypothesis
  confidence: PathConfidence;
  findingIds: string[];
  framing: string; // honest narrative framing; a hypothesis never reads as a confirmed breach
  remediation: string;
  // Propose-only. Running this validation routes through the governor (operate-gated separately).
  proposedValidation: { findingIds: string[]; note: string } | null;
};

export type DossierClientRollup = {
  clientId: string;
  clientName: string;
  entryVectorCount: number; // breach exposures + confirmed lookalikes for this client (counts only)
  corroboratedCount: number; // proven-live credentials + armed lookalikes (a real, corroborated way in)
  topConfidence: PathConfidence;
};

// A shared-infrastructure pattern across the portfolio (the Arida/Granier template): the SAME attacker
// infrastructure pattern touching >= 2 clients, surfaced as pattern + affected-client COUNT only. No single
// client's domains, secrets, or finding ids cross this boundary.
export type SharedPattern = {
  kind: "impersonation-template" | "breach-source";
  pattern: string;
  clientCount: number;
  note: string;
};

export type AdversaryDossier = {
  scope: "estate" | "client";
  empty: boolean;
  // CLIENT detail (empty on estate).
  footprint: DossierEntryVector[];
  mostLikelyPathIn: ReasonedPath | null;
  headline: string;
  // ESTATE aggregate (empty on client).
  rollup: DossierClientRollup[];
  sharedPatterns: SharedPattern[];
};

type Bound = { severity: Severity; confidence: PathConfidence };

// A per-finding severity+confidence bounder that composes the amplification guard. CORROBORATION REQUIRES REAL
// EVIDENCE, never the exposure graph's own severity: a takeover path is floored at "high" by the graph as its
// triage model, but that floor is NOT active-exploitation or a Layer 3 proof, so it does NOT license a severe
// dossier claim. Corroboration = a gated Layer 3 proof (proven), or an OBSERVED active signal (a weaponized/
// live lookalike). Everything else is a HYPOTHESIS, capped to the non-severe tier -- so a chain of low findings
// can never compound into a high path. A code signal is delegated to guardCodeAmplification verbatim.
function makeBounder(ctx: ArgusContext, proven: Set<string>): (findingId: string) => Bound {
  const meta = new Map<string, { severity: Severity; sourceAgent: string; validated: boolean; active: boolean }>();
  for (const f of ctx.findings) meta.set(f.id, { severity: f.severity, sourceAgent: f.sourceAgent, validated: proven.has(f.id), active: f.sourceAgent === IMPERSONATION_AGENT && (f.severity === "high" || f.severity === "critical") });
  for (const n of ctx.exposure.nodes) if (n.findingId && n.severity && !meta.has(n.findingId)) meta.set(n.findingId, { severity: n.severity, sourceAgent: "exposed-service", validated: proven.has(n.findingId), active: false });
  return (findingId: string): Bound => {
    const m = meta.get(findingId);
    if (!m) return { severity: "low", confidence: "hypothesis" };
    if (isCodeSignal(m.sourceAgent)) {
      const g = guardCodeAmplification({ sourceAgent: m.sourceAgent, severity: m.severity, reachable: false, activelyExploited: m.active, validated: m.validated });
      return { severity: g.cappedSeverity, confidence: g.framing === "proven-exploitable" ? "proven" : g.corroborated ? "corroborated" : "hypothesis" };
    }
    if (m.validated) return { severity: m.severity, confidence: "proven" };
    if (m.active) return { severity: m.severity, confidence: "corroborated" };
    return { severity: capSeverity(m.severity), confidence: "hypothesis" }; // grounded hypothesis, capped
  };
}

// Compose the grounded, guard-bounded adversary dossier for a scope. Client = that org's attacker's-eye
// footprint + reasoned path in; estate = a portfolio threat picture (which clients targeted + shared-infra
// patterns), each client's specifics walled to its own view.
export async function adversaryDossierForScope(orgId: string, scope: Scope): Promise<AdversaryDossier> {
  if (scope.kind === "estate") return estateDossier(orgId);

  const ctx = await buildArgusContext(orgId, scope);

  // The proven set (a gated Layer 3 proof stands under the finding -- this is exactly how a 3.2 breach
  // credential that was proven-live reads, since validateCredentials sets the breach finding confirmed_live).
  const proven = new Set(
    (await prisma.insight.findMany({ where: { orgId, id: { in: [...ctx.findingIds] }, validationStatus: { in: ["confirmed_live", "emulated_benign_proof"] } }, select: { id: true } })).map((r) => r.id)
  );
  // The per-finding bounder: corroboration requires real evidence (an L3 proof or an observed active signal),
  // NOT the exposure graph's own floored severity. This is what keeps a chain of low findings from compounding.
  const bound = makeBounder(ctx, proven);

  const footprint = buildFootprint(ctx, bound);
  const mostLikelyPathIn = reasonPathIn(ctx, footprint, bound);

  const empty = footprint.length === 0 && mostLikelyPathIn === null;
  const headline = empty
    ? "An external attacker sees no correlatable way in from the current real signal (honest-empty)."
    : mostLikelyPathIn === null
      ? `${footprint.length} outside-in exposure${footprint.length === 1 ? "" : "s"} in the attacker's view; no single reasoned path in yet.`
      : mostLikelyPathIn.confidence === "hypothesis"
        ? `Most likely path in (a HYPOTHESIS grounded in real exposure, not a confirmed breach): ${mostLikelyPathIn.title}.`
        : `Most likely path in (${mostLikelyPathIn.confidence}): ${mostLikelyPathIn.title}.`;

  return { scope: "client", empty, footprint, mostLikelyPathIn, headline, rollup: [], sharedPatterns: [] };
}

function buildFootprint(ctx: ArgusContext, bound: (id: string) => Bound): DossierEntryVector[] {
  const vectors: DossierEntryVector[] = [];

  // Exposed services / attack surface: the exposure-graph entry nodes (kind service/surface), grounded on the
  // node's real finding id.
  for (const n of ctx.exposure.nodes) {
    if (n.kind !== "service" && n.kind !== "surface") continue;
    if (!n.findingId || !ctx.findingIds.has(n.findingId)) continue;
    const b = bound(n.findingId);
    vectors.push({ kind: "exposed-service", label: n.label, findingIds: [n.findingId], severity: b.severity, confidence: b.confidence, note: confidenceNote(b.confidence, "a reachable external service") });
  }
  // Leaked / breach credentials (3.2): a proven-live credential is a direct login path in.
  for (const f of ctx.findings) {
    if (f.sourceAgent !== BREACH_AGENT) continue;
    const b = bound(f.id);
    vectors.push({ kind: "leaked-credential", label: f.title, findingIds: [f.id], severity: b.severity, confidence: b.confidence, note: confidenceNote(b.confidence, "a leaked credential for the client's own asset") });
  }
  // Impersonation / lookalikes (3.1): a weaponized/live lookalike (high grounded severity) is an observed
  // active credential-harvest path (corroborated); a merely-registered one is a hypothesis.
  for (const f of ctx.findings) {
    if (f.sourceAgent !== IMPERSONATION_AGENT) continue;
    const b = bound(f.id);
    vectors.push({ kind: "impersonation", label: f.title, findingIds: [f.id], severity: b.severity, confidence: b.confidence, note: confidenceNote(b.confidence, "a lookalike domain positioned to harvest credentials") });
  }

  // Highest-confidence, highest-severity first.
  vectors.sort((a, b) => CONF_RANK[b.confidence] - CONF_RANK[a.confidence] || SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.label.localeCompare(b.label));
  return vectors;
}

// Reason the single most likely path in: the strongest of the correlated exposure-graph paths (already
// grounded + guard-bounded) and the strongest outside-in footprint vector (a direct entry). Grounded and
// guard-bounded; a hypothesis is never rendered as a confirmed breach. null when there is no real candidate.
function reasonPathIn(ctx: ArgusContext, footprint: DossierEntryVector[], bound: (id: string) => Bound): ReasonedPath | null {
  type Cand = { title: string; steps: ReasonedPathStep[]; findingIds: string[]; severity: Severity; confidence: PathConfidence; remediation: string };
  const cands: Cand[] = [];

  // Correlated multi-step paths from the exposure graph (grounded by construction). The path's severity and
  // confidence are the MAX over its underlying findings' GUARD-BOUNDED bounds -- NOT the graph's floored path
  // severity. So a takeover path of two individually-low, uncorroborated findings stays a capped hypothesis;
  // it cannot compound into a high path. Only a genuinely proven/active underlying finding escalates it.
  for (const p of ctx.exposure.paths) {
    const real = p.findingIds.filter((id) => ctx.findingIds.has(id));
    if (real.length === 0) continue; // never a path with no real backing finding
    let severity: Severity = "info";
    let confidence: PathConfidence = "hypothesis";
    for (const id of real) {
      const b = bound(id);
      if (SEV_RANK[b.severity] > SEV_RANK[severity]) severity = b.severity;
      if (CONF_RANK[b.confidence] > CONF_RANK[confidence]) confidence = b.confidence;
    }
    const steps: ReasonedPathStep[] = p.steps.map((text, i) => ({ text, findingIds: [real[Math.min(i, real.length - 1)]] }));
    cands.push({ title: p.title, steps, findingIds: real, severity, confidence, remediation: p.remediation });
  }

  // A direct entry from the strongest footprint vector (e.g. a proven-live credential = a direct login). The
  // vector's severity/confidence are already guard-bounded, so a hypothesis vector stays capped here too.
  const top = footprint[0];
  if (top) {
    cands.push({
      title: `Direct entry via ${top.kind === "leaked-credential" ? "a leaked credential" : top.kind === "impersonation" ? "credential harvesting" : "an exposed service"}`,
      steps: [{ text: top.label, findingIds: top.findingIds }],
      findingIds: top.findingIds,
      severity: top.severity,
      confidence: top.confidence,
      remediation: top.kind === "leaked-credential" ? "Rotate the exposed credential and enforce MFA; re-prove it dead." : top.kind === "impersonation" ? "Pursue takedown of the lookalike and warn the targeted users." : "Restrict or patch the exposed service and remove it from the public surface.",
    });
  }

  if (cands.length === 0) return null; // honest-empty: not enough real signal to reason a path
  cands.sort((a, b) => CONF_RANK[b.confidence] - CONF_RANK[a.confidence] || SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.title.localeCompare(b.title));
  const w = cands[0];
  const framing =
    w.confidence === "hypothesis"
      ? "A hypothesis grounded in real exposure, not a confirmed breach: it is capped at a non-severe tier until a gated validation corroborates it."
      : w.confidence === "proven"
        ? "Corroborated by a gated Layer 3 proof."
        : "Corroborated by the guard-bounded exposure graph (a real, reachable high-severity path).";
  // Propose (never run) a gated validation of the path, unless it is already proven.
  const proposedValidation = w.confidence === "proven" ? null : { findingIds: w.findingIds, note: "propose a gated attack-path validation of this path; it routes through the governor and runs nothing without an armed, in-scope authorization" };
  return { title: w.title, steps: w.steps, severity: w.severity, confidence: w.confidence, findingIds: w.findingIds, framing, remediation: w.remediation, proposedValidation };
}

function confidenceNote(c: PathConfidence, subject: string): string {
  if (c === "proven") return `${subject}, proven live by a gated Layer 3 validation`;
  if (c === "corroborated") return `${subject}, corroborated as a real reachable exposure`;
  return `${subject}, detected but not corroborated -- a lower-confidence hypothesis, never assumed a live breach`;
}

// ESTATE: a portfolio threat picture -- which clients are targeted, and shared-infrastructure patterns. COUNTS
// and PATTERNS only; no single client's finding detail, secret, fingerprint, or domain crosses the boundary.
async function estateDossier(orgId: string): Promise<AdversaryDossier> {
  const [ce, imp] = await Promise.all([
    credentialExposureLifecycleForScope(orgId, { kind: "estate" }),
    impersonationKillChainForScope(orgId, { kind: "estate" }),
  ]);

  const byClient = new Map<string, DossierClientRollup>();
  const bump = (clientId: string, clientName: string): DossierClientRollup => {
    let r = byClient.get(clientId);
    if (!r) { r = { clientId, clientName, entryVectorCount: 0, corroboratedCount: 0, topConfidence: "hypothesis" }; byClient.set(clientId, r); }
    return r;
  };
  for (const r of ce.rollup) {
    const row = bump(r.clientId, r.clientName);
    row.entryVectorCount += r.total;
    row.corroboratedCount += r.provenLive;
    if (r.provenLive > 0) row.topConfidence = "proven";
  }
  for (const r of imp.rollup) {
    if (r.domainCount === 0) continue;
    const row = bump(r.clientId, r.clientName);
    row.entryVectorCount += r.domainCount;
    row.corroboratedCount += r.armedCount;
    if (r.armedCount > 0 && row.topConfidence !== "proven") row.topConfidence = "corroborated";
  }
  const rollup = [...byClient.values()]
    .filter((r) => r.entryVectorCount > 0)
    .sort((a, b) => CONF_RANK[b.topConfidence] - CONF_RANK[a.topConfidence] || b.corroboratedCount - a.corroboratedCount || b.entryVectorCount - a.entryVectorCount);

  // Shared-infrastructure patterns (the Arida/Granier template): the SAME lookalike technique or breach source
  // touching >= 2 distinct clients. Counts only -- no client id, domain, or secret is surfaced.
  const sharedPatterns: SharedPattern[] = [];
  const impPairs = await prisma.impersonationDomain.findMany({ where: { orgId }, select: { technique: true, clientId: true }, distinct: ["technique", "clientId"] });
  const techClients = new Map<string, Set<string>>();
  for (const p of impPairs) { const s = techClients.get(p.technique) ?? new Set(); s.add(p.clientId); techClients.set(p.technique, s); }
  for (const [technique, clients] of techClients) if (clients.size >= 2) sharedPatterns.push({ kind: "impersonation-template", pattern: `${technique} lookalike template`, clientCount: clients.size, note: `the same ${technique} lookalike pattern targets ${clients.size} clients (shared attacker infrastructure); specifics are walled to each client's view` });
  const brPairs = await prisma.breachExposure.findMany({ where: { orgId }, select: { sourceType: true, clientId: true }, distinct: ["sourceType", "clientId"] });
  const srcClients = new Map<string, Set<string>>();
  for (const p of brPairs) { const s = srcClients.get(p.sourceType) ?? new Set(); s.add(p.clientId); srcClients.set(p.sourceType, s); }
  for (const [sourceType, clients] of srcClients) if (clients.size >= 2) sharedPatterns.push({ kind: "breach-source", pattern: `${sourceType} corpus`, clientCount: clients.size, note: `credentials from the same ${sourceType} source expose ${clients.size} clients; specifics are walled to each client's view` });
  sharedPatterns.sort((a, b) => b.clientCount - a.clientCount || a.pattern.localeCompare(b.pattern));

  const empty = rollup.length === 0 && sharedPatterns.length === 0;
  const headline = empty
    ? "No portfolio outside-in threat signal in scope (honest-empty)."
    : `${rollup.length} client${rollup.length === 1 ? "" : "s"} with outside-in exposure; ${sharedPatterns.length} shared-infrastructure pattern${sharedPatterns.length === 1 ? "" : "s"} across the portfolio.`;
  return { scope: "estate", empty, footprint: [], mostLikelyPathIn: null, headline, rollup, sharedPatterns };
}

// Grounding self-check (for tests + a guard against a future ungrounded code path): every footprint vector and
// every reasoned-path step must cite only real finding ids in the allow-list. Returns one violation per breach.
export function dossierGroundingViolations(dossier: AdversaryDossier, findingIds: Set<string>): string[] {
  const out: string[] = [];
  for (const v of dossier.footprint) {
    if (v.findingIds.length === 0) { out.push(`ungrounded footprint vector "${v.label}" cites no finding`); continue; }
    for (const id of v.findingIds) if (!findingIds.has(id)) out.push(`ungrounded footprint vector "${v.label}" cites finding ${id} not in scope`);
  }
  const p = dossier.mostLikelyPathIn;
  if (p) {
    if (p.findingIds.length === 0) out.push(`ungrounded reasoned path "${p.title}" has no backing finding`);
    for (const id of p.findingIds) if (!findingIds.has(id)) out.push(`ungrounded reasoned path "${p.title}" cites finding ${id} not in scope`);
    for (const s of p.steps) {
      if (s.findingIds.length === 0) out.push(`ungrounded path step "${s.text}" cites no finding`);
      for (const id of s.findingIds) if (!findingIds.has(id)) out.push(`ungrounded path step "${s.text}" cites finding ${id} not in scope`);
    }
  }
  return out;
}
