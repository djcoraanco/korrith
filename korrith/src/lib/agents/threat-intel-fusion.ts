import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildArgusContext, type ArgusContext } from "@/lib/argus/context";
import { matchNewsToEstate, type BridgeMatch } from "@/lib/agents/news-bridge";
import { activeThreatActors } from "@/lib/agents/threat-informed-emulation";
import { matchKevToFindings, type KevDeadline } from "@/lib/agents/kev";
import { anticipatePaths, anticipatedGraph } from "@/lib/exposure-graph";
import { optimizeRemediation } from "@/lib/argus/remediation";

/*
 * Argus threat-weighted intelligence brain: one capability with three faces, all GROUNDED and HONEST,
 * and PURE REASONING over existing data (it runs no active test, invokes no engine/provider/gate, and
 * walks the graph in reasoning only). It composes the existing modules and reinvents nothing:
 * buildArgusContext, the News-Bridge real-identifier matcher, the Phase 5b threat-actor mapping, the
 * exposure graph anticipation, the longitudinal reasoning, and businessWeight.
 *
 * SCORE DISCIPLINE (load-bearing): this produces a THREAT-WEIGHTED PRIORITY ordering/overlay ONLY. It
 * NEVER changes the locked posture score or any finding's severity, exactly as businessWeight ranks
 * without moving the score.
 *
 * 1) FUSION: for each REAL external match to this scope (a News-Bridge match on a CVE id / named
 *    component the scope runs / a threat actor whose sector matches and maps to a confirmed exposure),
 *    a fused item carrying the internal finding + the external signal + a threat-weight derived from
 *    how active the signal is. It never invents a finding and never moves the score. Honest-empty when
 *    there is no real match (the common, correct state); fuzzy/topical similarity is NOT a match.
 * 2) PREDICTION: the real exposure graph walked 2 to 3 hops forward from confirmed exposures (labelled
 *    anticipated, walks nothing), ranked by the fusion threat-weight, businessWeight and reachability,
 *    plus the single cheapest pre-emptive fix that breaks the most predicted paths.
 * 3) AI-SPEED: for fused items that match ACTIVE exploitation, the honest time dimension (the
 *    exposure's age against the observed external activity). No active-exploitation signal means NO
 *    velocity flag (honest-empty); no countdown is invented from nothing.
 */

export type VelocityFraming = { activeExploitation: boolean; ageDays: number | null; framing: string };

// The CISA KEV overlay folded into a fused item: a known-exploited CVE, its federal patch deadline and
// the known-ransomware-use flag. A reference, never an exploit.
export type FusedKev = { cveId: string; dueDate: Date | null; deadline: KevDeadline; knownRansomwareUse: boolean };

export type FusedItem = {
  findingId: string;
  title: string;
  severity: Severity; // UNCHANGED: the overlay never moves severity
  threatWeight: number;
  reasons: string[];
  matchKind: BridgeMatch["matchKind"];
  matchedOn: string;
  news: { id: string; title: string; sourceName: string; sourceUrl: string; publishedAt: Date; category: string } | null;
  actors: string[];
  kev: FusedKev | null; // present when the finding's CVE is on the CISA KEV catalog (known-exploited)
  derivedFrom: string[]; // BOTH the internal finding AND the external signal
  velocity: VelocityFraming | null; // AI-speed: present ONLY on an active-exploitation match
};

export type PredictedMove = {
  id: string;
  title: string;
  endTarget: string;
  severity: Severity;
  threatWeight: number;
  businessWeight: number;
  findingIds: string[];
  nextHopFindingId: string | null;
  predicted: true;
  rationale: string;
  derivedFrom: string[];
};

export type ThreatWeightedIntel = {
  scope: "estate" | "client";
  scopeLabel: string;
  fusion: FusedItem[];
  predictions: PredictedMove[];
  preemptiveFix: { title: string; detail: string; findingId: string } | null;
  weightByFinding: Record<string, number>;
  empty: boolean;
};

const DAY_MS = 86_400_000;
const KIND_WEIGHT: Record<BridgeMatch["matchKind"], number> = { cve: 3, component: 2, ttp: 2 };

// Build the threat-weighted intelligence for a scope. PURE READ: it composes grounded data and
// produces an ordering overlay only. Walks nothing, runs nothing, writes nothing, moves no score.
export async function buildThreatWeightedIntel(orgId: string, scope: ActiveScope, opts: { context?: ArgusContext; now?: Date } = {}): Promise<ThreatWeightedIntel> {
  const now = opts.now ?? new Date();
  const ctx = opts.context ?? (await buildArgusContext(orgId, scope));
  const businessWeight = ctx.business.weight;
  const createdAtById = new Map(ctx.findings.map((f) => [f.id, f.createdAt]));

  const [bridge, actors, kevOverlays] = await Promise.all([
    matchNewsToEstate(orgId, scope, { context: ctx, now }),
    activeThreatActors(orgId, scope, { context: ctx, now }),
    matchKevToFindings(orgId, scope, { now }),
  ]);
  const findingById = new Map(ctx.findings.map((f) => [f.id, f]));

  // ---- 1) FUSION (and the AI-speed velocity framing folded in) --------------------------------
  const fusion: FusedItem[] = [];
  const fusedByFinding = new Map<string, FusedItem>();
  const weightByFinding: Record<string, number> = {};
  for (const m of bridge) {
    const cat = m.news.category;
    const activeExploitation = cat === "active-exploitation";
    // Active actors connected to this match: named in the same news item, or sector-relevant.
    const relevantActors = actors.filter((a) => a.newsItemIds.includes(m.news.id) || (!a.namedInFeed && a.actor.sectors.length > 0)).map((a) => a.actor.name);
    const base = KIND_WEIGHT[m.matchKind];
    const exploitBoost = activeExploitation ? 2 : 0;
    const actorBoost = relevantActors.length ? 1 : 0;
    // The threat-weight scales by businessWeight (ranking only, never the score). Deterministic.
    const threatWeight = Math.round((base + exploitBoost + actorBoost) * businessWeight * 100) / 100;
    weightByFinding[m.findingId] = (weightByFinding[m.findingId] ?? 0) + threatWeight;

    const reasons = [`matched on ${m.matchedOn} (real identifier)`, "named in the current security news"];
    if (activeExploitation) reasons.push("the signal is active exploitation");
    if (relevantActors.length) reasons.push(`active threat actor(s): ${relevantActors.join(", ")}`);

    // AI-speed: ONLY on an active-exploitation match. Otherwise no flag (honest-empty), no invented countdown.
    let velocity: VelocityFraming | null = null;
    if (activeExploitation) {
      const created = createdAtById.get(m.findingId) ?? null;
      const ageDays = created ? Math.max(0, Math.floor((now.getTime() - created.getTime()) / DAY_MS)) : null;
      velocity = { activeExploitation: true, ageDays, framing: `This matches an actively-exploited ${m.matchKind === "cve" ? m.matchedOn : "threat"}${ageDays != null ? `, and the exposure has been open ${ageDays} day${ageDays === 1 ? "" : "s"}` : ""}. The exploit window is collapsing; act now.` };
    }

    const fi: FusedItem = {
      findingId: m.findingId,
      title: m.findingTitle,
      severity: m.severity,
      threatWeight,
      reasons,
      matchKind: m.matchKind,
      matchedOn: m.matchedOn,
      news: { id: m.news.id, title: m.news.title, sourceName: m.news.sourceName, sourceUrl: m.news.sourceUrl, publishedAt: m.news.publishedAt, category: m.news.category },
      actors: relevantActors,
      kev: null,
      derivedFrom: m.derivedFrom,
      velocity,
    };
    fusion.push(fi);
    fusedByFinding.set(m.findingId, fi);
  }

  // KEV is a first-class fusion signal: a CVE on the CISA Known Exploited Vulnerabilities catalog is
  // confirmed exploited in the wild (the strongest actively-weaponized signal), with a known-ransomware
  // flag the strongest of all. It raises the fused threat-weight (priority only, never the score). A
  // KEV match on a finding with no news still fuses (KEV alone is a real external signal). Honest-empty
  // still holds: this only fires on a genuine catalog match to a real finding.
  for (const k of kevOverlays) {
    const ransomwareBoost = k.knownRansomwareUse ? 2 : 0;
    const overdueBoost = k.deadline?.overdue ? 1 : 0;
    const kevWeight = Math.round((5 + ransomwareBoost + overdueBoost) * businessWeight * 100) / 100;
    weightByFinding[k.findingId] = (weightByFinding[k.findingId] ?? 0) + kevWeight;
    const fkev: FusedKev = { cveId: k.cveId, dueDate: k.dueDate, deadline: k.deadline, knownRansomwareUse: k.knownRansomwareUse };
    const kevReason = `on the CISA KEV catalog (known-exploited)${k.knownRansomwareUse ? ", known ransomware use" : ""}${k.deadline ? (k.deadline.overdue ? `, federal deadline OVERDUE` : `, ${k.deadline.daysToDue} day(s) to the federal deadline`) : ""}`;
    const created = createdAtById.get(k.findingId) ?? null;
    const ageDays = created ? Math.max(0, Math.floor((now.getTime() - created.getTime()) / DAY_MS)) : null;
    const kevVelocity: VelocityFraming = { activeExploitation: true, ageDays, framing: `${k.cveId} is confirmed exploited in the wild (CISA KEV)${k.deadline ? (k.deadline.overdue ? `; the federal patch deadline is OVERDUE (${k.dueDate?.toISOString().slice(0, 10)})` : `; ${k.deadline.daysToDue} day(s) to the federal patch deadline`) : ""}. Act now.` };
    const existing = fusedByFinding.get(k.findingId);
    if (existing) {
      existing.threatWeight = Math.round((existing.threatWeight + kevWeight) * 100) / 100;
      existing.reasons.push(kevReason);
      existing.kev = fkev;
      existing.derivedFrom = [...new Set([...existing.derivedFrom, ...k.derivedFrom])];
      if (!existing.velocity) existing.velocity = kevVelocity;
    } else {
      const f = findingById.get(k.findingId);
      const fi: FusedItem = {
        findingId: k.findingId,
        title: f?.title ?? k.vulnerabilityName,
        severity: f?.severity ?? "high",
        threatWeight: kevWeight,
        reasons: [`matched on ${k.cveId} (real CVE)`, kevReason],
        matchKind: "cve",
        matchedOn: k.cveId,
        news: null,
        actors: [],
        kev: fkev,
        derivedFrom: k.derivedFrom,
        velocity: kevVelocity,
      };
      fusion.push(fi);
      fusedByFinding.set(k.findingId, fi);
    }
  }
  fusion.sort((a, b) => b.threatWeight - a.threatWeight || a.findingId.localeCompare(b.findingId));

  // ---- 2) PREDICTION (walk the real graph forward from confirmed footholds) --------------------
  const confirmedRows = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live" }, select: { id: true } });
  const confirmedIds = new Set(confirmedRows.map((r) => r.id).filter((id) => ctx.findingIds.has(id)));
  const anticipated = anticipatePaths(ctx.exposure, confirmedIds, 3);
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  const ranked = anticipated
    .map((p) => {
      const pathWeight = p.findingIds.reduce((s, id) => s + (weightByFinding[id] ?? 0), 0);
      // Threat-weighted first, then the path's own severity/value score, then reachability (shorter is
      // more reachable). businessWeight scales the ranking, never the score.
      const rankScore = pathWeight * 1000 + p.score * businessWeight - p.findingIds.length;
      return { p, pathWeight, rankScore };
    })
    .sort((a, b) => b.rankScore - a.rankScore || a.p.id.localeCompare(b.p.id));

  const predictions: PredictedMove[] = ranked.slice(0, 6).map(({ p, pathWeight }) => ({
    id: `predict:${p.id}`,
    title: `Predicted next move: ${p.title.replace(/^Anticipated path: /, "")}`,
    endTarget: p.endTarget,
    severity: p.severity,
    threatWeight: pathWeight,
    businessWeight,
    findingIds: p.findingIds,
    nextHopFindingId: p.nextHopFindingId,
    predicted: true,
    rationale: `Reasoned forward over the real exposure graph from a confirmed foothold${pathWeight > 0 ? `, weighted by active external threat signal (${pathWeight})` : ""}. Anticipated, not confirmed.`,
    derivedFrom: [...new Set([p.startConfirmedFindingId, ...p.findingIds.filter((id) => (weightByFinding[id] ?? 0) > 0)])],
  }));
  predictions.sort((a, b) => b.threatWeight - a.threatWeight || order.indexOf(a.severity) - order.indexOf(b.severity) || a.id.localeCompare(b.id));

  // The single cheapest pre-emptive fix over the PREDICTED path set (min-cut, reusing optimizeRemediation).
  let preemptiveFix: ThreatWeightedIntel["preemptiveFix"] = null;
  if (predictions.length) {
    const predictedPaths = ranked.slice(0, 6).map((r) => r.p);
    const plan = optimizeRemediation(anticipatedGraph(ctx.exposure, predictedPaths));
    const top = plan.items[0];
    if (top) preemptiveFix = { title: `Pre-emptive fix: ${top.title}`, detail: `${top.remediation} Breaks ${top.pathsClosed.length} predicted path${top.pathsClosed.length === 1 ? "" : "s"} before they are taken (anticipated, never confirmed).`, findingId: top.findingId };
  }

  return {
    scope: ctx.scope,
    scopeLabel: ctx.scopeLabel,
    fusion,
    predictions,
    preemptiveFix,
    weightByFinding,
    empty: fusion.length === 0 && predictions.length === 0,
  };
}
