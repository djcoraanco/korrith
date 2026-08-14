import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ArgusContext } from "@/lib/argus/context";

/*
 * Argus grounding guard. The hard rule: every Argus claim traces to a real finding. This
 * extends the exposure-graph "every edge derives from a real finding" rule to ALL Argus
 * output: an Argus reasoning conclusion that asserts a risk must cite at least one backing
 * finding id, and every id it cites must reference a finding that actually exists in scope.
 *
 * Honest states: if Argus cannot ground a conclusion it does not assert it. The deterministic
 * grounded reasoner below only ever emits claims built FROM real findings, so it is grounded
 * by construction; the guard catches anything (a model-authored claim, a future code path)
 * that would assert an ungrounded risk.
 */

// The source-agent tags for Argus reasoning output. The grounding guard checks every
// risk-class insight from these sources is backed by real findings.
export const ARGUS_REASONING_SOURCES = ["argus-core", "argus-reason"] as const;

export type GroundedClaimKind = "risk" | "action" | "opportunity";

// A reasoning claim that carries the exact real finding ids it was derived from. A risk or
// action claim with no findingIds is ungrounded and rejected by the guard.
export type GroundedClaim = {
  kind: GroundedClaimKind;
  title: string;
  body: string;
  severity: Severity;
  findingIds: string[];
};

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };

// Deterministic grounded reasoning: the higher-order conclusions Argus draws over the real
// findings, each citing the exact finding ids it is built from. Grounded by construction.
//   - every correlated exposure path becomes a risk claim citing its path findings;
//   - a concentration of high/critical findings on one host becomes a risk claim citing them.
// Never emits a claim with no backing finding.
export function groundedRiskClaims(ctx: ArgusContext): GroundedClaim[] {
  const claims: GroundedClaim[] = [];

  // 1) Each attack path is a grounded, higher-order risk (the correlation of real findings).
  for (const p of ctx.exposure.paths) {
    const real = p.findingIds.filter((id) => ctx.findingIds.has(id));
    if (real.length === 0) continue; // never assert a path with no real backing finding
    claims.push({
      kind: "risk",
      title: p.title,
      body: `${p.steps.join(" -> ")}. ${p.remediation}`,
      severity: p.severity,
      findingIds: real,
    });
  }

  // 2) A concentration of high/critical security findings on a single host: a grounded risk
  //    that the host is the portfolio's weakest point. Cites the exact findings.
  const byHost = new Map<string, { ids: string[]; top: Severity }>();
  for (const f of ctx.findings) {
    if (!f.security) continue;
    if (f.severity !== "high" && f.severity !== "critical") continue;
    const host = f.entityId;
    const cur = byHost.get(host) ?? { ids: [], top: "low" as Severity };
    cur.ids.push(f.id);
    if (SEV_WEIGHT[f.severity] > SEV_WEIGHT[cur.top]) cur.top = f.severity;
    byHost.set(host, cur);
  }
  for (const [, g] of byHost) {
    if (g.ids.length < 2) continue; // a single finding is not a concentration
    claims.push({
      kind: "risk",
      title: `${g.ids.length} high-severity findings concentrated on one asset`,
      body: "Multiple high or critical findings share one asset, which makes it the highest-leverage place to remediate first.",
      severity: g.top,
      findingIds: [...g.ids],
    });
  }

  return claims;
}

// The grounding check over a set of claims and the real context: a risk or action claim must
// cite at least one backing finding, and every cited id must be a real finding in scope.
// Returns one human-readable violation per offending claim (empty when all are grounded).
export function groundingViolations(ctx: ArgusContext, claims: GroundedClaim[]): string[] {
  const out: string[] = [];
  for (const c of claims) {
    const grounds = c.kind === "risk" || c.kind === "action";
    if (grounds && c.findingIds.length === 0) {
      out.push(`ungrounded ${c.kind}: "${c.title}" asserts a risk with no backing finding`);
      continue;
    }
    for (const id of c.findingIds) {
      if (!ctx.findingIds.has(id)) {
        out.push(`ungrounded ${c.kind}: "${c.title}" cites finding ${id} which does not exist in scope`);
        break;
      }
    }
  }
  return out;
}

// The exposure-graph grounding rule, surfaced as a checker: every path derives from real
// findings, and every node's findingId (when present) is a real finding in scope.
export function exposureGroundingViolations(ctx: ArgusContext): string[] {
  const out: string[] = [];
  for (const p of ctx.exposure.paths) {
    if (p.findingIds.length === 0) {
      out.push(`exposure path "${p.title}" has no backing finding`);
      continue;
    }
    for (const id of p.findingIds) {
      if (!ctx.findingIds.has(id)) out.push(`exposure path "${p.title}" cites finding ${id} not in scope`);
    }
  }
  for (const n of ctx.exposure.nodes) {
    if (n.findingId && !ctx.findingIds.has(n.findingId)) out.push(`exposure node "${n.label}" cites finding ${n.findingId} not in scope`);
  }
  return out;
}

// The PERSISTED grounding guard over an org's Argus reasoning insights: any Argus-produced
// risk-class insight (sourceAgent argus-core, severity high or critical, open) must cite at
// least one backing finding via derivedFrom, and every cited id must reference an Insight that
// actually exists. Returns a violation per offending insight (empty when all are grounded).
export async function dbGroundingViolations(orgId: string): Promise<string[]> {
  const insights = await prisma.insight.findMany({
    where: { orgId, sourceAgent: { in: [...ARGUS_REASONING_SOURCES] }, status: { in: ["open", "acknowledged"] }, severity: { in: ["high", "critical"] } },
    select: { id: true, title: true, derivedFrom: true },
  });
  if (insights.length === 0) return [];
  const referenced = new Set<string>();
  for (const i of insights) for (const id of i.derivedFrom) referenced.add(id);
  const existing = referenced.size
    ? new Set((await prisma.insight.findMany({ where: { orgId, id: { in: [...referenced] } }, select: { id: true } })).map((r) => r.id))
    : new Set<string>();
  const out: string[] = [];
  for (const i of insights) {
    if (i.derivedFrom.length === 0) {
      out.push(`Argus risk insight "${i.title}" (${i.id}) cites no backing finding`);
      continue;
    }
    const missing = i.derivedFrom.filter((id) => !existing.has(id));
    if (missing.length) out.push(`Argus risk insight "${i.title}" (${i.id}) cites non-existent finding(s) ${missing.join(", ")}`);
  }
  return out;
}
