import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { exportForensicCustody } from "@/lib/agents/forensic-custody";
import {
  ATTESTATION_VERSION,
  PQ_STATUS_NOTE,
  attestationTtlMs,
  signAndPersistAttestation,
  type AttestationBody,
  type AttestationClaim,
  type PortfolioSummary,
  type SignedAttestation,
} from "@/lib/agents/posture-attestation";

/*
 * Verifiable proof-of-non-exposure (1.4). Where 1.1 attests what was validated and what closed
 * (positives), this attests a verifiable NEGATIVE: "this specific exposure was tested and is provably
 * absent, here is the evidence." Scoped, signed, custody-anchored, and verifiable by a third party
 * (1.2) without trusting Korrith. This is the honest-states discipline as a primitive: a credible
 * tested-absent claim, NEVER an untested assumption of clean.
 *
 * THE LINE (load-bearing, harder here than anywhere else in the product):
 *   - ATTACHES ONLY TO A REAL EXECUTED TEST: a non-exposure claim attaches ONLY to a finding closed by a
 *     genuine verifying re-scan (resolutionEvidence.verifyingScanEventId): a real check that ran and
 *     returned absent, carrying that test's evidence and a custody link. An untested "clean" is the
 *     single worst failure here, so it never happens: nothing untested becomes a claim.
 *   - THREE STATES NEVER COLLAPSE: tested-absent (a real check ran and found nothing, attestable),
 *     not-tested (no executed test, honest-unavailable, NEVER rendered as absent), and present (the
 *     exposure exists, the positive case 1.1 handles). An untested item is honest-unavailable, full stop.
 *   - HONEST-SCOPED: each claim is bounded to EXACTLY what was tested (the specific exposure, the
 *     specific scope/entity, the time it ran), never a blanket all-clear and never a claim about
 *     anything not tested.
 *   - SIGNED + CUSTODY-ANCHORED + VERIFIABLE: signed and anchored like 1.1, and verified via 1.2.
 *   - BOTH PROFILES: client tested-absent claims; an estate portfolio non-exposure view (a distribution
 *     of what is tested-absent across N clients) that leaks NO single client's data, counts only.
 *   - NO SCORE MOVE: read-only of the findings and custody chain.
 */

export type ExposureState = "tested-absent" | "not-tested" | "present";

function sha256hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
function scopeKeyOf(scope: ActiveScope): string {
  return scope.kind === "client" ? `client:${scope.clientId}` : "estate";
}

export const NON_EXPOSURE_DISCLAIMER =
  "This is a verifiable proof-of-non-exposure: each entry states that ONE specific exposure was tested by a real executed check at a stated time and was found absent, with the verifying test as evidence. It is bounded to EXACTLY what was tested, NOT a blanket all-clear and NOT a claim about anything untested. An untested exposure is honest-unavailable, never asserted clean. It is an ASSESSMENT for assurance support, NOT a certification, guarantee or warranty. Every entry traces to a real verifying test and custody entry.";

type ResolvedRow = { id: string; title: string; severity: string; entityType: string; entityId: string; status: string; resolvedAt: Date | null; resolutionEvidence: unknown };

function verifyingScanIdOf(resolutionEvidence: unknown): string | null {
  const e = resolutionEvidence && typeof resolutionEvidence === "object" ? (resolutionEvidence as { verifyingScanEventId?: unknown }) : {};
  const v = e.verifyingScanEventId;
  return typeof v === "string" && v.length > 0 ? v : null;
}

// The honest state of a finding as a non-exposure question. tested-absent ONLY when it was closed by a
// real verifying re-scan; present when it is still open; not-tested otherwise (resolved without a real
// verifying test, or never tested) which is honest-unavailable and NEVER absent.
export function exposureStateOf(f: { status: string; resolutionEvidence: unknown }): ExposureState {
  if (f.status === "open" || f.status === "acknowledged") return "present";
  if (f.status === "resolved" && verifyingScanIdOf(f.resolutionEvidence)) return "tested-absent";
  return "not-tested";
}

// Resolved findings in scope (a tested-absent is always a RESOLVED finding). Client-boundary-bound: a
// client read sees only its own (client-level and its sites') resolved findings. The active-insights
// reader excludes resolved findings, so this queries directly with the same boundary.
async function scopeResolvedFindings(orgId: string, scope: ActiveScope): Promise<ResolvedRow[]> {
  const select = { id: true, title: true, severity: true, entityType: true, entityId: true, status: true, resolvedAt: true, resolutionEvidence: true } as const;
  if (scope.kind === "client") {
    const siteIds = (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id);
    return prisma.insight.findMany({ where: { orgId, status: "resolved", OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds } }] }, select });
  }
  return prisma.insight.findMany({ where: { orgId, status: "resolved" }, select });
}

// The proof hash binds a non-exposure claim to EXACTLY this finding, verifying test, time and scope, so
// it cannot be stretched to cover anything else without breaking.
function nonExposureProofHash(r: { id: string; entityType: string; entityId: string }, verifyingScanEventId: string, testedAt: Date): string {
  return sha256hex(`absent|${r.id}|${verifyingScanEventId}|${testedAt.toISOString()}|${r.entityType}:${r.entityId}`).slice(0, 16);
}

// Build (and persist) the bounded tested-absent claims for a scope: ONLY findings closed by a real
// verifying re-scan. Each claim carries its verifying test, time, scope and a custody-chain link.
export async function buildNonExposureClaims(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<AttestationClaim[]> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  const rows = await scopeResolvedFindings(orgId, scope);
  const custody = await exportForensicCustody(orgId, scope, { now });
  const custodyByFinding = new Map(custody.entries.filter((e) => e.source === "validated-evidence" && e.entryType === "closed").map((e) => [e.backingRef, e.refId]));

  const claims: AttestationClaim[] = [];
  for (const r of rows) {
    if (exposureStateOf(r) !== "tested-absent") continue; // tested-absent ONLY; never an untested clean
    const verifyingScanEventId = verifyingScanIdOf(r.resolutionEvidence)!;
    const testedAt = r.resolvedAt ?? now;
    const proofHash = nonExposureProofHash(r, verifyingScanEventId, testedAt);
    const custodyRef = custodyByFinding.get(r.id) ?? null;
    await prisma.nonExposureClaim.upsert({
      where: { orgId_scopeKey_findingId_verifyingScanEventId: { orgId, scopeKey, findingId: r.id, verifyingScanEventId } },
      create: { orgId, scopeKey, findingId: r.id, exposure: r.title, entityType: r.entityType, entityId: r.entityId, testedAt, verifyingScanEventId, proofHash, custodyRef },
      update: { exposure: r.title, testedAt, proofHash, custodyRef },
    });
    claims.push({ findingId: r.id, title: r.title, severity: r.severity, phase: "non-exposure", phaseLabel: "tested-absent verification", proven: `this exposure was tested by a real verifying check (${verifyingScanEventId}) on ${testedAt.toISOString().slice(0, 10)} and is absent (the re-scan no longer reproduces it)`, validatedAt: testedAt.toISOString(), proofHash, custodyRef });
  }
  return claims;
}

// The current tested-absent proof hashes for a scope (for the verifier's currency check). A claim whose
// hash is no longer here is stale (the exposure reappeared, or the bound no longer holds).
export async function currentTestedAbsentProofHashes(orgId: string, scope: ActiveScope): Promise<Set<string>> {
  const rows = await scopeResolvedFindings(orgId, scope);
  const set = new Set<string>();
  for (const r of rows) {
    if (exposureStateOf(r) !== "tested-absent") continue;
    const v = verifyingScanIdOf(r.resolutionEvidence)!;
    set.add(nonExposureProofHash(r, v, r.resolvedAt ?? new Date(0)));
  }
  return set;
}

// The estate non-exposure portfolio: a distribution of tested-absent counts across N clients, with NO
// single client's data (counts only). Exported so the verifier (1.2) can re-derive the current counts
// to detect a stale portfolio non-exposure attestation.
export async function estateNonExposureCounts(orgId: string, now: Date): Promise<PortfolioSummary> {
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const byTestedAbsent: Record<string, number> = { "0": 0, "1-5": 0, "6+": 0 };
  let testedAbsentTotal = 0;
  for (const c of clients) {
    const claims = await buildNonExposureClaims(orgId, { kind: "client", clientId: c.id, clientName: c.name }, { now });
    testedAbsentTotal += claims.length;
    const bucket = claims.length === 0 ? "0" : claims.length <= 5 ? "1-5" : "6+";
    byTestedAbsent[bucket] += 1;
  }
  return { clientCount: clients.length, byBand: {}, totalValidatedExposures: 0, totalProvenClosed: 0, testedAbsentTotal, byTestedAbsent };
}

// Build, sign and persist a verifiable proof-of-non-exposure attestation. A client scope produces the
// scope's bounded tested-absent claims; an estate scope produces the portfolio non-exposure distribution
// (counts only). Honest-unavailable (empty) when no exposure has a real tested-absent result. Verifiable
// via 1.2. Read-only of the findings; moves no score.
export async function buildNonExposureAttestation(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<SignedAttestation> {
  const now = opts.now ?? new Date();
  const expiresAt = new Date(now.getTime() + attestationTtlMs()).toISOString();
  const custody = await exportForensicCustody(orgId, scope, { now });
  let body: AttestationBody;
  if (scope.kind === "client") {
    const claims = await buildNonExposureClaims(orgId, scope, { now });
    body = { version: ATTESTATION_VERSION, kind: "client-non-exposure", scopeLabel: scope.clientName, issuedAt: now.toISOString(), expiresAt, custodyHead: custody.chain.head ?? "", custodyChainIntact: custody.chain.intact, disclaimer: NON_EXPOSURE_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: claims.length === 0, claims, portfolio: null };
  } else {
    const portfolio = await estateNonExposureCounts(orgId, now);
    body = { version: ATTESTATION_VERSION, kind: "estate-non-exposure-portfolio", scopeLabel: "estate portfolio", issuedAt: now.toISOString(), expiresAt, custodyHead: custody.chain.head ?? "", custodyChainIntact: custody.chain.intact, disclaimer: NON_EXPOSURE_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: (portfolio.testedAbsentTotal ?? 0) === 0, claims: [], portfolio };
  }
  const signed = await signAndPersistAttestation(orgId, scopeKeyOf(scope), body, now);
  // Link the persisted claims to this attestation (traceability), for a client scope.
  if (scope.kind === "client") await prisma.nonExposureClaim.updateMany({ where: { orgId, scopeKey: scopeKeyOf(scope), attestationId: null }, data: { attestationId: signed.id } });
  return signed;
}
