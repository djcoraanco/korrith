import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, capabilityOfSource } from "@/lib/cyber";
import { correlateAttackPaths } from "@/lib/exposure-graph";
import { validateAttackPath, type AttackPathInput, type AttackPathResult } from "@/lib/agents/attack-path-validation";
import type { ActiveScope } from "@/lib/profile";

/*
 * Identity-first attack validation (identity-attack-validation): GATED validation of the IDENTITY attack
 * paths Korrith already surfaces (MFA-not-enforced, privileged accounts, session and token, new-admin),
 * composing the existing exposure-graph identity paths and the existing attack-path and credential
 * validators on the identity layer. PROPOSE-ONLY.
 *
 * THE LINE (load-bearing): Argus PROPOSES, the gated engine EXECUTES. This module adds NO offensive
 * primitive: the actual walk runs through the EXISTING validateAttackPath, which chains the already-gated
 * Phase 2 (reachability) and Phase 3 (credential/access) validators, each hop INDIVIDUALLY gated,
 * lockout-aware, fingerprint-only, non-destructive and benign-proof-only, and confirms the path
 * "traversable" ONLY when EVERY hop validated, stopping at the authorization (scope) boundary. A proven
 * traversable identity path is upserted confirmed_live by the cage, so it flows into the Phase 6 assurance
 * ledger and the proven-exploitability triage automatically.
 *
 * GROUNDING: an identity path is proposed only over the scope's REAL identity findings that correlate into
 * a path; client-boundary-safe (a client never sees the estate's identity findings).
 */

export const IDENTITY_ATTACK_AGENT = "identity-attack-validation";

// Is this an IDENTITY-layer finding (the identity attack surface)? The identity-access capability owns MFA
// posture, privileged accounts and new-admin; a confirmed credential/access finding is also identity. A
// title/recommendation regex catches the identity language regardless of source (host-agent included).
const IDENTITY_RE = /no mfa|mfa not (enforced|enabled)|without mfa|multi-?factor|privileged account|admin (account|without)|new admin|newly elevated|session (token|hijack|fixation)|\btoken\b|access control|weak[\s-]?auth/i;
export function isIdentityFinding(f: { title: string; recommendation?: string | null; sourceAgent: string }): boolean {
  const cap = capabilityOfSource(f.sourceAgent);
  if (cap === "identity-access" || cap === "credential-validation") return true;
  return IDENTITY_RE.test(`${f.title} ${f.recommendation ?? ""}`);
}

type ScopeFinding = { id: string; title: string; recommendation: string | null; severity: Severity; sourceAgent: string; entityType: string; validationStatus: string | null };

async function scopeFindings(orgId: string, scope: ActiveScope): Promise<ScopeFinding[]> {
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const rows = await insightsForClient(orgId, scope.clientId, sites.map((s) => s.id));
    return rows.map((f) => ({ id: f.id, title: f.title, recommendation: f.recommendation, severity: f.severity, sourceAgent: f.sourceAgent, entityType: f.entityType, validationStatus: f.validationStatus }));
  }
  return prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select: { id: true, title: true, recommendation: true, severity: true, sourceAgent: true, entityType: true, validationStatus: true } });
}

export type IdentityPathCandidate = { id: string; title: string; findingIds: string[]; endTitle: string; severity: Severity; reason: string };

// The IDENTITY attack paths worth a gated validation, from the scope's REAL CONFIRMED findings: a path
// (from correlateAttackPaths) that includes at least one identity-layer hop (e.g. MFA-not-enforced on a
// reachable privileged account). PROPOSE-ONLY: it correlates and ranks; it probes nothing, calls no gate,
// and changes no status. Only the gated engine attempts.
export async function identityPathsWorthValidating(orgId: string, scope: ActiveScope, limit = 4): Promise<IdentityPathCandidate[]> {
  const findings = await scopeFindings(orgId, scope);
  // Only CONFIRMED exposures are real footholds the cage will chain (it re-checks this per hop).
  const confirmed = findings.filter((f) => isSecurityFinding(f) && f.validationStatus === "confirmed_live" && f.sourceAgent !== "attack-path-validation");
  const identityIds = new Set(confirmed.filter((f) => isIdentityFinding(f)).map((f) => f.id));
  if (identityIds.size === 0) return [];
  const { paths } = correlateAttackPaths(confirmed);
  return paths
    .filter((p) => p.findingIds.some((id) => identityIds.has(id)))
    .slice(0, limit)
    .map((p) => ({ id: p.id, title: p.title, findingIds: p.findingIds, endTitle: confirmed.find((f) => f.id === p.findingIds[p.findingIds.length - 1])?.title ?? "the end target", severity: p.severity, reason: "an identity attack path (a reachable, weak-auth privileged account chain) over the client's own confirmed findings; propose a gated, hop-by-hop, lockout-aware identity validation (each hop benign and individually gated; proven traversable only when every hop validates)" }));
}

// Validate ONE identity attack path through the EXISTING gated attack-path validator. This adds no new
// offensive primitive: it delegates straight to validateAttackPath, which walks the identity hops, each
// individually gated (testType attack-path-validation, then the underlying reachability/credential
// validator gates AGAIN), kill-switch re-checked between hops, lockout-aware and fingerprint-only on a
// credential hop, benign-proof-only, stopping at the scope boundary. Confirmed-traversable ONLY when every
// hop validated; the confirmed path is upserted confirmed_live (into the Phase 6 ledger and the triage).
export async function validateIdentityPath(orgId: string, input: AttackPathInput): Promise<AttackPathResult> {
  return validateAttackPath(orgId, input);
}

// A cheap, recursion-safe coverage state: how many identity attack paths are available to validate (over
// confirmed findings) and how many identity paths are already proven traversable. No Argus context, no
// network. Scope-bound.
export async function identityAttackCoverage(orgId: string, scope: ActiveScope): Promise<{ state: "live" | "available"; candidates: number; proven: number }> {
  const findings = await scopeFindings(orgId, scope);
  const confirmed = findings.filter((f) => isSecurityFinding(f) && f.validationStatus === "confirmed_live");
  const identityIds = new Set(confirmed.filter((f) => f.sourceAgent !== "attack-path-validation" && isIdentityFinding(f)).map((f) => f.id));
  let candidates = 0;
  if (identityIds.size > 0) {
    const { paths } = correlateAttackPaths(confirmed.filter((f) => f.sourceAgent !== "attack-path-validation"));
    candidates = paths.filter((p) => p.findingIds.some((id) => identityIds.has(id))).length;
  }
  // A proven identity path: an attack-path-validation confirmed finding whose chain includes an identity hop.
  const provenRows = await prisma.insight.findMany({ where: { orgId, sourceAgent: "attack-path-validation", validationStatus: "confirmed_live", status: { in: ["open", "acknowledged"] } }, select: { title: true, recommendation: true, entityType: true, entityId: true } });
  const provenInScope = scope.kind === "client" ? provenRows.filter((r) => r.entityType === "client" && r.entityId === scope.clientId || r.entityType === "site") : provenRows;
  const proven = provenInScope.filter((r) => isIdentityFinding({ title: r.title, recommendation: r.recommendation, sourceAgent: "attack-path-validation" })).length;
  return { state: candidates > 0 || proven > 0 ? "live" : "available", candidates, proven };
}
