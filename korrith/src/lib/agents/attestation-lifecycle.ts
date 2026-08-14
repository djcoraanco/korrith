import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { freshnessOf, staleAfterMs, provenFreshness } from "@/lib/agents/continuous-validation";
import { buildAssuranceLedger } from "@/lib/agents/validated-exposure-assurance";
import { buildAttestation, computeEstatePortfolio, type AttestationBody, type SignedAttestation } from "@/lib/agents/posture-attestation";

/*
 * Attestation lifecycle and freshness (1.3). An attestation is only honest if its currency is honest: a
 * freshness derived from the recency of the validations behind it, a refresh cadence, an honest expiry,
 * and revocation when the posture materially changes.
 *
 * THE LINE (load-bearing honesty):
 *   - HONEST FRESHNESS: an attestation's freshness is DERIVED live from the recency of its underlying
 *     validations (composing continuous validation's validatedAt / reValidatedAt). A stale attestation
 *     reads stale, never silently assumed current.
 *   - HONEST EXPIRY: the expiry is signed into the body; an expired attestation reads expired, not
 *     silently current.
 *   - REAL REVOCATION: when the posture materially changes (a validated claim is no longer ledger-backed
 *     because the proven item lapsed or a previously-closed finding reopened and re-validated, or the
 *     portfolio distribution shifts), the attestation is revoked with a reason, and the verifier (1.2)
 *     reports it revoked.
 *   - BOTH PROFILES: a client attestation's freshness, expiry and revocation; and the estate portfolio's
 *     freshness derived from the clients' freshness and revocation when the book's distribution shifts,
 *     with no single client's detail leaking (counts only).
 *   - NO SCORE MOVE: read-only of the ledger and the findings' recency; it changes no score.
 */

export type FreshnessResult = { state: "fresh" | "stale"; staleCount: number; total: number; reason: string };

// Derive an attestation's CURRENT freshness from the recency of the validations behind it. Client: each
// claim's finding is fresh or stale by its recency (continuous validation's reValidatedAt ?? validatedAt
// against the freshness window); the attestation is stale if any claim aged or is no longer validated.
// Estate: derived from the clients' freshness as a COUNT of stale clients (no client identity).
export async function deriveAttestationFreshness(orgId: string, body: AttestationBody, now: Date): Promise<FreshnessResult> {
  const windowMs = staleAfterMs();
  if (body.kind === "client") {
    const ids = body.claims.map((c) => c.findingId);
    if (ids.length === 0) return { state: "fresh", staleCount: 0, total: 0, reason: "no claims to age (honest-empty)" };
    const rows = await prisma.insight.findMany({ where: { orgId, id: { in: ids } }, select: { id: true, validationStatus: true, validatedAt: true, reValidatedAt: true } });
    const byId = new Map(rows.map((r) => [r.id, r]));
    let staleCount = 0;
    for (const c of body.claims) {
      const r = byId.get(c.findingId);
      const f = r ? freshnessOf(r, now, windowMs) : "stale"; // a claim whose validation is gone reads stale
      if (f !== "fresh") staleCount++;
    }
    return { state: staleCount > 0 ? "stale" : "fresh", staleCount, total: body.claims.length, reason: staleCount > 0 ? `${staleCount} of ${body.claims.length} validated claim(s) have aged past the freshness window` : "every validation behind the attestation is fresh" };
  }
  // Estate: a client is stale if any of its proven exposures has aged. Count stale clients; no identity.
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  let staleClients = 0;
  for (const c of clients) {
    const scope: ActiveScope = { kind: "client", clientId: c.id, clientName: c.name };
    const rows = await provenFreshness(orgId, scope, { now, windowMs });
    if (rows.some((r) => r.freshness === "stale")) staleClients++;
  }
  return { state: staleClients > 0 ? "stale" : "fresh", staleCount: staleClients, total: clients.length, reason: staleClients > 0 ? `${staleClients} of ${clients.length} client(s) have aged validations` : "every client's validations are fresh" };
}

// The freshness of a stored attestation, re-derived live.
export async function attestationFreshness(orgId: string, attestationId: string, now: Date = new Date()): Promise<FreshnessResult | null> {
  const rec = await prisma.attestation.findFirst({ where: { id: attestationId, orgId }, select: { body: true } });
  if (!rec) return null;
  return deriveAttestationFreshness(orgId, rec.body as unknown as AttestationBody, now);
}

// Detect a MATERIAL posture change that should revoke the attestation. Client: a claimed proofHash that
// is no longer in the current ledger (the proven item lapsed, or a previously-closed finding reopened
// and re-validated to a different proof). Estate: the portfolio distribution (counts) has shifted from
// the signed body. Returns the reason, or null when nothing material changed.
async function detectMaterialChange(orgId: string, body: AttestationBody, now: Date): Promise<string | null> {
  if (body.kind === "client") {
    if (body.claims.length === 0) return null;
    // Resolve the scope from a claim's finding (the body carries no client id, the client-boundary line).
    const first = await prisma.insight.findFirst({ where: { orgId, id: body.claims[0].findingId }, select: { entityType: true, entityId: true } });
    if (!first) return "a validated claim's finding is gone; the attestation no longer reflects the ledger";
    // Re-derive the current ledger for the scope and compare proof hashes.
    const clientId = await clientIdForFinding(orgId, first.entityType, first.entityId);
    const scope: ActiveScope = clientId ? { kind: "client", clientId, clientName: "" } : { kind: "estate" };
    const current = new Set((await buildAssuranceLedger(orgId, scope)).map((l) => l.proofHash));
    const gone = body.claims.filter((c) => !current.has(c.proofHash));
    if (gone.length > 0) return `${gone.length} validated claim(s) are no longer backed by the current ledger (a proven item lapsed or the posture materially changed)`;
    return null;
  }
  const fresh = await computeEstatePortfolio(orgId, now);
  const signed = body.portfolio;
  if (!signed) return null;
  if (fresh.clientCount !== signed.clientCount || fresh.totalValidatedExposures !== signed.totalValidatedExposures || fresh.totalProvenClosed !== signed.totalProvenClosed) {
    return "the portfolio distribution has materially shifted since issuance (client count or validated/closed totals changed)";
  }
  return null;
}

// Resolve a finding's client (for the client-scoped ledger re-derive), without putting any client id in
// the signed attestation body.
async function clientIdForFinding(orgId: string, entityType: string, entityId: string): Promise<string | null> {
  if (entityType === "client") return entityId;
  if (entityType === "site") {
    const site = await prisma.site.findFirst({ where: { id: entityId, orgId }, select: { clientId: true } });
    return site?.clientId ?? null;
  }
  return null;
}

export type LifecycleTickResult = { considered: number; expired: number; revoked: number; freshKept: number; staleMarked: number };

// One lifecycle pass over an org's active attestations: expire the past-expiry ones, revoke the ones
// whose posture materially changed (with a reason), and refresh the freshness snapshot of the rest. The
// verifier (1.2) reads the resulting status, so a revoked or expired attestation verifies as such. Run
// this on a cadence alongside continuous validation. Read-only of the sources; moves no score.
export async function attestationLifecycleTick(orgId: string, opts: { now?: Date } = {}): Promise<LifecycleTickResult> {
  const now = opts.now ?? new Date();
  const atts = await prisma.attestation.findMany({ where: { orgId, status: "active" }, select: { id: true, expiresAt: true, body: true } });
  const result: LifecycleTickResult = { considered: atts.length, expired: 0, revoked: 0, freshKept: 0, staleMarked: 0 };
  for (const a of atts) {
    const body = a.body as unknown as AttestationBody;
    if (a.expiresAt && a.expiresAt.getTime() <= now.getTime()) {
      await prisma.attestation.update({ where: { id: a.id }, data: { status: "expired" } });
      result.expired++;
      continue;
    }
    const material = await detectMaterialChange(orgId, body, now);
    if (material) {
      await prisma.attestation.update({ where: { id: a.id }, data: { status: "revoked", revokedAt: now, revokedReason: material } });
      result.revoked++;
      continue;
    }
    const fresh = await deriveAttestationFreshness(orgId, body, now);
    await prisma.attestation.update({ where: { id: a.id }, data: { freshness: fresh.state, freshnessAsOf: now } });
    if (fresh.state === "fresh") result.freshKept++; else result.staleMarked++;
  }
  return result;
}

// Refresh an attestation on its cadence: re-issue a new attestation for the same scope (composing the
// latest validated state, which continuous validation keeps current via reValidatedAt) and mark the
// prior attestation as superseded. Returns the new attestation, or null if the prior is not found.
export async function refreshAttestation(orgId: string, attestationId: string, opts: { now?: Date } = {}): Promise<SignedAttestation | null> {
  const rec = await prisma.attestation.findFirst({ where: { id: attestationId, orgId }, select: { id: true, scopeKey: true, scopeLabel: true } });
  if (!rec) return null;
  const scope: ActiveScope = rec.scopeKey.startsWith("client:") ? { kind: "client", clientId: rec.scopeKey.slice("client:".length), clientName: rec.scopeLabel } : { kind: "estate" };
  const next = await buildAttestation(orgId, scope, opts);
  await prisma.attestation.update({ where: { id: rec.id }, data: { supersededById: next.id } });
  return next;
}
