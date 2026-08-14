import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, capabilityOfSource } from "@/lib/cyber";
import { correlateAttackPaths } from "@/lib/exposure-graph";
import { validateAttackPath, type AttackPathInput, type AttackPathResult } from "@/lib/agents/attack-path-validation";
import { cloudPostureForScope, CLOUD_POSTURE_AGENT } from "@/lib/agents/cloud-posture";
import type { ActiveScope } from "@/lib/profile";

/*
 * Cloud attack-path validation (cloud-attack-validation): the CLOUD half of attack-path validation (the
 * identity and AD halves already exist). From the CSPM cloud-misconfiguration findings (over-permissive
 * IAM, public storage, internet-open security groups, exposed cloud services) it models cloud
 * privilege-escalation and lateral paths (Layer 2 assessment) and validates them through the EXISTING
 * gated cage (Layer 3, propose-only, governor).
 *
 * THE LINE (load-bearing):
 *   - LAYER 2 IS ASSESSMENT: cloud paths are modeled by correlating the scope's REAL internet-exposed
 *     CSPM findings (the exposure graph already classifies a public bucket / snapshot / image as a
 *     reachable data node and an open security group / public database as a reachable service node). It
 *     moves no score.
 *   - LAYER 3 IS GATED: validation delegates straight to validateAttackPath, which walks the cloud hops
 *     each individually gated (testType attack-path-validation, then the underlying reachability /
 *     credential validator gates AGAIN), benign-proof-only, denied without an active authorization. This
 *     module adds no new offensive primitive.
 *   - HONEST-UNAVAILABLE: cloud attack-path is honest-unavailable until a read-only cloud role is wired
 *     (CSPM is honest-unavailable today) and, for a client, until the client has authorized cloud reads.
 *     It NEVER fabricates a cloud path with no CSPM data.
 *   - OWNED-CLOUD FIRST: owned (estate) cloud is owned-first; a client cloud requires the client's
 *     recorded authorization (and a read-only role) AND the active-test authorization.
 */

export const CLOUD_ATTACK_AGENT = "cloud-attack-validation";

// Only a GENUINELY internet-exposed cloud resource is an attack-path node (a control gap like an
// over-permissive IAM policy or a no-MFA root account is a real finding but not an internet-facing
// node). These patterns mirror the exposure-graph classify() cloud rules so the same resources that
// become graph nodes are the ones proposed for validation.
const CLOUD_EXPOSURE_RE = /public (s3 )?bucket|public (rds )?snapshot|public (ami|machine image)|publicly readable|open to 0\.0\.0\.0\/0|security group open|publicly accessible (rds|database)/i;
export function isCloudExposureTitle(title: string): boolean {
  return CLOUD_EXPOSURE_RE.test(title);
}
export function isCloudExposureFinding(f: { title: string; sourceAgent: string }): boolean {
  return capabilityOfSource(f.sourceAgent) === CLOUD_POSTURE_AGENT && isCloudExposureTitle(f.title);
}

// Whether cloud reads are authorized for this scope: owned cloud (estate) is owned-first; a client
// cloud requires the client's recorded authorization (a read-only cloud role). Without it, cloud
// attack-path is honest-unavailable for that client (never a fabricated cloud path).
export async function cloudReadsAuthorized(orgId: string, scope: ActiveScope): Promise<boolean> {
  if (scope.kind !== "client") return true;
  const c = await prisma.client.findFirst({ where: { id: scope.clientId, orgId }, select: { cloudAuthorized: true } });
  return c?.cloudAuthorized === true;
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

export type CloudPathCandidate = { id: string; title: string; findingIds: string[]; endTitle: string; severity: Severity; reason: string };

// The CLOUD attack paths worth a gated validation, from the scope's REAL CONFIRMED CSPM exposure
// findings: a path (from correlateAttackPaths) that includes at least one cloud-exposure hop. PROPOSE-
// ONLY: it correlates and ranks; it probes nothing, calls no gate, and changes no status. Honest-
// unavailable (returns empty) for a client without cloud authorization, or where there is no CSPM
// exposure data (never a fabricated cloud path).
export async function cloudAttackPathsWorthValidating(orgId: string, scope: ActiveScope, limit = 4): Promise<CloudPathCandidate[]> {
  if (!(await cloudReadsAuthorized(orgId, scope))) return [];
  const findings = await scopeFindings(orgId, scope);
  const confirmed = findings.filter((f) => isSecurityFinding(f) && f.validationStatus === "confirmed_live" && f.sourceAgent !== "attack-path-validation");
  const cloudIds = new Set(confirmed.filter((f) => isCloudExposureFinding(f)).map((f) => f.id));
  if (cloudIds.size === 0) return [];
  const { paths } = correlateAttackPaths(confirmed);
  return paths
    .filter((p) => p.findingIds.some((id) => cloudIds.has(id)))
    .slice(0, limit)
    .map((p) => ({ id: p.id, title: p.title, findingIds: p.findingIds, endTitle: confirmed.find((f) => f.id === p.findingIds[p.findingIds.length - 1])?.title ?? "the end target", severity: p.severity, reason: "a cloud attack path (an internet-exposed cloud resource chaining toward sensitive data or privilege) over the scope's own confirmed CSPM findings; propose a gated, hop-by-hop, benign cloud validation (each hop individually gated; proven traversable only when every hop validates)" }));
}

// Validate ONE cloud attack path through the EXISTING gated attack-path validator. Adds no new
// offensive primitive: it delegates straight to validateAttackPath, which walks the cloud hops, each
// individually gated (testType attack-path-validation, then the underlying reachability/credential
// validator gates AGAIN), kill-switch re-checked between hops, benign-proof-only, stopping at the scope
// boundary. Denied without an active authorization. Confirmed-traversable ONLY when every hop validated.
export async function validateCloudAttackPath(orgId: string, input: AttackPathInput): Promise<AttackPathResult> {
  return validateAttackPath(orgId, input);
}

// A cheap coverage state: how many cloud attack paths are available to validate (over confirmed CSPM
// exposures) and how many are already proven traversable. Honest-unavailable when cloud reads are not
// authorized for the scope, or when there is no CSPM exposure data and no live cloud read (no cloud
// role wired). No network, no score move. Scope-bound.
export async function cloudAttackPathCoverage(orgId: string, scope: ActiveScope): Promise<{ state: "live" | "available" | "unavailable"; candidates: number; proven: number }> {
  if (!(await cloudReadsAuthorized(orgId, scope))) return { state: "unavailable", candidates: 0, proven: 0 };
  const findings = await scopeFindings(orgId, scope);
  const confirmed = findings.filter((f) => isSecurityFinding(f) && f.validationStatus === "confirmed_live");
  const cloudIds = new Set(confirmed.filter((f) => f.sourceAgent !== "attack-path-validation" && isCloudExposureFinding(f)).map((f) => f.id));
  if (cloudIds.size === 0) {
    // No CSPM exposure data: honest-unavailable until a read-only cloud role is wired (CSPM is honest-
    // unavailable today). If a live cloud read has run with no exposures, it is available, not a path.
    const cloud = await cloudPostureForScope(orgId, scope);
    return { state: cloud.state === "live" ? "available" : "unavailable", candidates: 0, proven: 0 };
  }
  const { paths } = correlateAttackPaths(confirmed.filter((f) => f.sourceAgent !== "attack-path-validation"));
  const candidates = paths.filter((p) => p.findingIds.some((id) => cloudIds.has(id))).length;
  // A proven cloud path: an attack-path-validation confirmed finding whose chain ends on a cloud exposure.
  const provenRows = await prisma.insight.findMany({ where: { orgId, sourceAgent: "attack-path-validation", validationStatus: "confirmed_live", status: { in: ["open", "acknowledged"] } }, select: { title: true, entityType: true, entityId: true } });
  const provenInScope = scope.kind === "client" ? provenRows.filter((r) => (r.entityType === "client" && r.entityId === scope.clientId) || r.entityType === "site") : provenRows;
  const proven = provenInScope.filter((r) => isCloudExposureTitle(r.title)).length;
  return { state: candidates > 0 || proven > 0 ? "live" : "available", candidates, proven };
}
