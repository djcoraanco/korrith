import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildArgusContext, type ArgusContext } from "@/lib/argus/context";
import { matchNewsToEstate } from "@/lib/agents/news-bridge";
import { proposeEmulationPlan, MAX_EMULATION_STEPS, MAX_PLANS, type EmulationPlan, type EmulationStep, type EmulationActorAttribution } from "@/lib/agents/adversary-emulation";
import { THREAT_ACTORS, sectorsForClient, type ThreatActor } from "@/lib/agents/threat-actor-mapping";

/*
 * Layer 3 Phase 5b: Threat-Informed Emulation. A planning/selection layer over the Phase 5 engine.
 * Argus chooses WHICH already-gated benign emulations to propose based on the specific threat actors
 * currently active against the scope, instead of generic exposure-grounded techniques. It EXECUTES
 * NOTHING and adds NO offensive content: it composes the existing proposeEmulationPlan (the confirmed-
 * exposure-grounded steps), the News-Bridge active-actor signal (the same stored news inputs), and a
 * curated, public actor-to-ATT&CK-technique-ID mapping (references only). Execution stays the
 * UNCHANGED Phase 5 runEmulationPlan, gated per step, benign-proof-only.
 *
 * Grounding is doubled: a step survives only when its technique is BOTH actor-relevant (documented for
 * an actor active against this scope, named in the feed or mapped to the sector) AND tied to a real
 * CONFIRMED exposure in this estate. Anything not tied to a confirmed exposure is discarded. Each
 * surviving step cites BOTH the confirmed exposure AND the active-actor / news source (derivedFrom).
 */

export type ActiveThreatActor = { actor: ThreatActor; newsItemIds: string[]; reason: string; namedInFeed: boolean };

// Build a word-boundary, case-insensitive matcher for an actor's name and aliases.
function actorRegex(a: ThreatActor): RegExp {
  const terms = [a.name, ...a.aliases].map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`\\b(?:${terms.join("|")})\\b`, "i");
}

// The threat actors currently ACTIVE and relevant to the scope: named in the stored news feed (a real
// signal), and/or documented to target the scope's sector (a real client attribute, commerce). Reads
// only real data; never fabricated. Walks nothing.
export async function activeThreatActors(orgId: string, scope: ActiveScope, opts: { context?: ArgusContext; now?: Date } = {}): Promise<ActiveThreatActor[]> {
  const ctx = opts.context ?? (await buildArgusContext(orgId, scope));
  const news = await prisma.newsItem.findMany({ orderBy: { publishedAt: "desc" }, take: 200, select: { id: true, title: true, summary: true, relevanceNote: true } });
  const sectors = ctx.client ? sectorsForClient({ commerce: ctx.client.commerce }) : [];

  const out: ActiveThreatActor[] = [];
  for (const actor of THREAT_ACTORS) {
    const re = actorRegex(actor);
    const newsItemIds = news.filter((n) => re.test(`${n.title} ${n.summary} ${n.relevanceNote ?? ""}`)).map((n) => n.id);
    const sectorRelevant = sectors.some((s) => actor.sectors.includes(s));
    if (newsItemIds.length === 0 && !sectorRelevant) continue; // not active here, discard
    const reason = newsItemIds.length
      ? `named as active in the security news (${actor.note})`
      : `documented to target your sector (${actor.note})`;
    out.push({ actor, newsItemIds, reason, namedInFeed: newsItemIds.length > 0 });
  }
  return out;
}

// Propose an ordered, ATT&CK-mapped, ACTOR-ATTRIBUTED plan. It takes the Phase 5 confirmed-exposure
// steps and KEEPS only those whose technique an active actor is documented to use, attributing each
// surviving step to the actor(s) and grounding it in BOTH the confirmed exposure and the actor source.
// Bounded by the existing MAX_EMULATION_STEPS / MAX_PLANS. Walks nothing; executes nothing.
export async function proposeThreatInformedPlan(orgId: string, scope: ActiveScope, opts: { context?: ArgusContext; now?: Date } = {}): Promise<EmulationPlan[]> {
  const ctx = opts.context ?? (await buildArgusContext(orgId, scope));
  const [basePlans, actors, bridge] = await Promise.all([
    proposeEmulationPlan(orgId, scope, { context: ctx, now: opts.now }),
    activeThreatActors(orgId, scope, { context: ctx, now: opts.now }),
    matchNewsToEstate(orgId, scope, { context: ctx, now: opts.now }),
  ]);
  if (basePlans.length === 0 || actors.length === 0) return [];
  const baseSteps = basePlans[0].steps;
  const emergingFindingIds = new Set(bridge.map((m) => m.findingId));

  const attributed: { step: EmulationStep; emerging: boolean }[] = [];
  for (const step of baseSteps) {
    // Keep the step only if an ACTIVE actor is documented to use this technique (actor-relevant), and
    // it is already a CONFIRMED exposure (the base step guarantees that).
    const relevant = actors.filter((a) => a.actor.techniqueIds.includes(step.technique.techniqueId));
    if (relevant.length === 0) continue;

    const actorAttribution: EmulationActorAttribution[] = relevant.map((a) => ({ name: a.actor.name, reason: a.reason, newsItemIds: a.newsItemIds }));
    // derivedFrom cites the confirmed exposure, the active-actor / news source, AND (from the adaptive
    // base proposal) the confirmed exposures that chain to reach this step, so the actor-attributed plan
    // stays both chain-aware and doubly grounded. Every chain anchor is a confirmed exposure.
    const newsAnchors = [...new Set(relevant.flatMap((a) => a.newsItemIds))].map((id) => `news:${id}`);
    const actorAnchors = relevant.filter((a) => a.newsItemIds.length === 0).map((a) => `actor:${a.actor.id}`);
    const chainAnchors = step.derivedFrom ?? [step.findingId];
    const derivedFrom = [...new Set([...chainAnchors, step.findingId, ...newsAnchors, ...actorAnchors])];

    const names = actorAttribution.map((a) => a.name).join(", ");
    attributed.push({
      step: {
        ...step,
        rationale: `${step.technique.tactic}: emulate ${step.technique.techniqueId} (${step.technique.name}) against the confirmed exposure "${step.findingId}" because ${names} ${relevant.length === 1 ? "is" : "are"} active against this scope and documented to use it.`,
        actors: actorAttribution,
        derivedFrom,
      },
      emerging: emergingFindingIds.has(step.findingId),
    });
  }
  if (attributed.length === 0) return [];

  // Externally active (emerging) exposures lead, then the base order. Deterministic.
  attributed.sort((a, b) => Number(b.emerging) - Number(a.emerging));
  const steps = attributed.slice(0, MAX_EMULATION_STEPS).map((a) => a.step);
  const plan: EmulationPlan = {
    id: `threatplan:${steps.map((s) => s.findingId).join(":").slice(0, 80)}`,
    title: `Threat-informed plan: ${steps.length} actor-attributed ATT&CK step${steps.length === 1 ? "" : "s"} over confirmed exposures`,
    steps,
    derivedFrom: [...new Set(steps.flatMap((s) => s.derivedFrom ?? [s.findingId]))],
  };
  return [plan].slice(0, MAX_PLANS);
}
