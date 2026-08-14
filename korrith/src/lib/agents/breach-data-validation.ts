import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { isDomainScannable } from "@/lib/domain-verify";
import { recordAudit } from "@/lib/audit";
import { validateCredentials, secretFingerprint, type CredentialAttempter, type CredentialValidationResult } from "@/lib/agents/credential-validation";
import { exposureFingerprint, breachProviderFromEnv, type BreachIntelProvider, BREACH_AGENT } from "@/lib/agents/breach-exposure";
import { credentialExposureLifecycle, breachClosureEvidence, type CredentialExposureLifecycle } from "@/lib/agents/credential-exposure-lifecycle";

/*
 * Breach-data validation: take a leaked credential surfaced by breach-exposure and, GATED, validate
 * whether it is still ACCEPTED on the client's AUTHORIZED login, WITHOUT ever persisting the secret. This
 * is COMPOSITION: breach-exposure is the SOURCE (a leaked credential for the client's own asset, stored as
 * a fingerprint plus metadata, never the secret) and the EXISTING credential-validation Layer 3 validator
 * is the CAGE (gated, lockout-aware, non-destructive, accepted-only-when-confirmed, fingerprint-only).
 *
 * THE LINE (load-bearing): Argus PROPOSES, the gated engine EXECUTES. This module adds NO offensive
 * primitive: the actual attempt runs through the EXISTING validateCredentials, whose attempter is the
 * injectable offensive boundary (benign stub in tests; the real single-request attempter only runs gated
 * on owned staging, never in CI because the gate fails closed). Authorization-gated, staging-first.
 *
 * SECRET DISCIPLINE (load-bearing): the plaintext credential is received from the breach-intel provider
 * TRANSIENTLY at test time, used for the single gated, lockout-aware attempt, and NEVER persisted. Only
 * the fingerprint (which already matches the stored BreachExposure fingerprint) and the accepted-or-not
 * result are kept. GROUNDING: only the client's OWN leaked credentials on AUTHORIZED targets.
 */

export const BREACH_VALIDATION_AGENT = "breach-data-validation";

// The leaked-credential breach-exposure findings worth a gated credential validation: the client's own
// breach-exposure findings (entityType client) that are credential/account exposures and not yet
// confirmed. PROPOSE-ONLY: this returns candidates for the existing Validate path; it probes nothing,
// calls no gate, and changes no status. Only the gated engine attempts.
export type BreachValidationCandidate = { id: string; title: string; asset: string; reason: string };
export async function breachCredentialsWorthValidating(orgId: string, scope: ActiveScope, limit = 6): Promise<BreachValidationCandidate[]> {
  const clientIds = scope.kind === "client" ? [scope.clientId] : (await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true } })).map((c) => c.id);
  if (clientIds.length === 0) return [];
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const findings = await prisma.insight.findMany({ where: { orgId, status: { in: open }, sourceAgent: BREACH_AGENT, entityType: "client", entityId: { in: clientIds } }, select: { id: true, title: true, entityId: true, validationStatus: true } });
  const out: BreachValidationCandidate[] = [];
  for (const f of findings) {
    if (f.validationStatus === "confirmed_live") continue; // already proven; nothing to propose
    // A leaked credential / corporate account is what we can validate; surface its asset (the client's own).
    const exp = await prisma.breachExposure.findFirst({ where: { orgId, clientId: f.entityId, exposureType: { in: ["credential", "corporate-account", "stealer-log"] } }, orderBy: { firstSeenAt: "desc" }, select: { asset: true } });
    if (!exp) continue;
    out.push({ id: f.id, title: f.title, asset: exp.asset, reason: "a leaked credential for the client's own asset; propose a gated, lockout-aware credential validation to test whether it is still accepted on the AUTHORIZED login (the secret is received transiently and never stored)" });
    if (out.length >= limit) break;
  }
  return out;
}

export type BreachValidationResult =
  | { ran: false; status: "unavailable" | "no-exposure" | "denied"; reason: string }
  | { ran: true; status: "accepted" | "not-accepted"; accepted: boolean; attempts: number; stoppedForLockout: boolean; findingIds: string[]; reason: string };

// Validate ONE breach-exposure leaked-credential finding through the EXISTING gated credential-validator.
// The breach-intel provider supplies the plaintext TRANSIENTLY (only at this moment, never persisted);
// we match it to the stored fingerprint (grounding: the same leaked credential), then hand the single
// candidate to validateCredentials, which gates (testType credential-validation), is lockout-aware,
// fingerprints the secret, and on ACCEPTED upserts a confirmed_live finding (promoted to PROVEN and the
// Phase 6 assurance ledger). NOT-ACCEPTED leaves the breach finding detected (the leaked credential is
// stale). PROVIDER-UNAVAILABLE means there is nothing to validate (honest), and no attempt runs.
export async function validateBreachCredential(
  orgId: string,
  breachFindingId: string,
  input: { provider: BreachIntelProvider; attempter?: CredentialAttempter; environment: string; lockoutThreshold?: number | null; actorId?: string | null; now?: Date }
): Promise<BreachValidationResult> {
  const now = input.now ?? new Date();
  const finding = await prisma.insight.findFirst({ where: { id: breachFindingId, orgId, sourceAgent: BREACH_AGENT, entityType: "client" }, select: { id: true, entityId: true } });
  if (!finding) return { ran: false, status: "no-exposure", reason: "no breach-exposure finding to validate" };
  const clientId = finding.entityId;

  // The client's OWN verified assets (the authorization boundary): a hit must match one of these.
  const sites = await prisma.site.findMany({ where: { orgId, clientId, domain: { isNot: null } }, select: { domain: true } });
  const assets = new Set<string>();
  for (const s of sites) if (s.domain && isDomainScannable(s.domain)) assets.add(s.domain.name.split(":")[0].trim().toLowerCase());
  if (assets.size === 0) return { ran: false, status: "no-exposure", reason: "the client has no verified asset to validate against" };

  // PROVIDER-UNAVAILABLE: nothing to validate (honest), no attempt.
  if (!input.provider.configured) return { ran: false, status: "unavailable", reason: "no breach-intel source configured, so the plaintext could not be obtained; nothing to validate" };

  // Receive the plaintext TRANSIENTLY for the client's own assets. The secret lives only in this scope.
  let hits;
  try { hits = await input.provider.query([...assets]); }
  catch (e) { return { ran: false, status: "unavailable", reason: `the breach-intel provider was unavailable: ${e instanceof Error ? e.message.slice(0, 160) : "query failed"}` }; }

  // The stored fingerprints for this client (we validate a credential we genuinely already surfaced).
  const stored = new Set((await prisma.breachExposure.findMany({ where: { orgId, clientId }, select: { fingerprint: true } })).map((r) => r.fingerprint));

  // Build the single gated candidate from a hit that (a) matches the client's own asset, (b) carries a
  // real secret, and (c) matches a stored fingerprint (grounding: the same leaked credential we surfaced).
  let targetAsset: string | null = null;
  let username = "";
  let secret = "";
  for (const h of hits) {
    const asset = h.asset.trim().toLowerCase();
    if (!assets.has(asset) || !h.secret) continue;
    if (!stored.has(exposureFingerprint(h.secret))) continue; // must be a credential we already surfaced
    targetAsset = asset; secret = h.secret; username = `breach-account@${asset}`; break;
  }
  if (!targetAsset || !secret) return { ran: false, status: "no-exposure", reason: "no matching leaked credential with a recoverable plaintext for the client's own asset; nothing to validate" };

  // Hand the single candidate to the EXISTING gated, lockout-aware validator. It gates first (DENIED
  // without an active armed authorization covering the asset), fingerprints the secret, and NEVER stores
  // the plaintext. We hold `secret` only for this call; it is never written here.
  const res: CredentialValidationResult = await validateCredentials(orgId, breachFindingId, {
    environment: input.environment,
    targetOverride: { target: targetAsset, port: 443 },
    candidates: [{ kind: "reused", username, secret, note: "a leaked credential surfaced by breach-exposure; validated transiently, never stored" }],
    attempter: input.attempter,
    lockoutThreshold: input.lockoutThreshold ?? null,
    actorId: input.actorId,
    now,
  });
  // The plaintext is intentionally not referenced again; only its fingerprint (below) and the result.
  const fp = secretFingerprint(secret);
  if (!res.ran) return { ran: false, status: "denied", reason: res.reason };
  return {
    ran: true,
    status: res.credentialConfirmed ? "accepted" : "not-accepted",
    accepted: res.credentialConfirmed,
    attempts: res.attempts,
    stoppedForLockout: res.stoppedForLockout,
    findingIds: res.findingIds,
    reason: res.credentialConfirmed ? `the leaked credential (${fp}) is STILL ACCEPTED on the authorized login; promoted to a PROVEN exposed-credential finding, rotate now` : `the leaked credential (${fp}) was NOT accepted; it is stale (the breach finding stays detected, honestly)`,
  };
}

// A cheap, recursion-safe coverage state: how many of the client's own leaked-credential breach findings
// are candidates for a gated validation, and how many are already proven (Layer 3 confirmed). No network,
// no Argus context. Scope-bound.
export async function breachDataValidationCoverage(orgId: string, scope: ActiveScope): Promise<{ state: "live" | "available"; candidates: number; proven: number }> {
  const clientIds = scope.kind === "client" ? [scope.clientId] : (await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true } })).map((c) => c.id);
  if (clientIds.length === 0) return { state: "available", candidates: 0, proven: 0 };
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const findings = await prisma.insight.findMany({ where: { orgId, status: { in: open }, sourceAgent: BREACH_AGENT, entityType: "client", entityId: { in: clientIds } }, select: { validationStatus: true } });
  const proven = findings.filter((f) => f.validationStatus === "confirmed_live").length;
  const candidates = findings.length - proven;
  return { state: findings.length > 0 ? "live" : "available", candidates, proven };
}

/*
 * Phase 3.2 -- the RE-PROOF that closes the loop. A credential-exposure is asserted "re-proven-closed" ONLY
 * here, and ONLY on a real gated re-check: a leaked credential that was PROVEN-LIVE is re-validated through
 * the governor, and the closure is earned ONLY when that re-check returns NOT-ACCEPTED (the credential is
 * dead after rotation). Every other outcome leaves the exposure honestly un-closed:
 *   - not previously proven-live      -> nothing to re-prove (never closes a never-live exposure this way)
 *   - the re-check is DENIED/unavailable -> unverified; NEVER closed (an un-runnable check is not a closure)
 *   - the re-check is STILL ACCEPTED   -> still proven-live; NEVER closed (rotation not yet effective)
 * The gate is STRUCTURAL, not policy: the re-check runs through validateBreachCredential -> validateCredentials
 * -> canRunActiveTest, which fails closed. There is no path to a closure that does not pass the governor.
 * SECRET-NEVER-PERSISTED: the plaintext is handled only transiently inside the existing validator; the closure
 * evidence written here carries no secret, no plaintext, no fingerprint.
 */
export type BreachReproofResult =
  | { closed: false; ran: false; status: "no-exposure" | "not-proven-live" | "unavailable" | "denied"; reason: string }
  | { closed: false; ran: true; status: "still-live"; reason: string }
  | { closed: true; ran: true; status: "re-proven-closed"; reason: string };

export async function reproveBreachExposureClosure(
  orgId: string,
  breachFindingId: string,
  input: { provider: BreachIntelProvider; attempter?: CredentialAttempter; environment: string; lockoutThreshold?: number | null; actorId?: string | null; now?: Date }
): Promise<BreachReproofResult> {
  const now = input.now ?? new Date();
  const finding = await prisma.insight.findFirst({ where: { id: breachFindingId, orgId, sourceAgent: BREACH_AGENT, entityType: "client" }, select: { id: true, validationStatus: true, status: true } });
  if (!finding) return { closed: false, ran: false, status: "no-exposure", reason: "no breach-exposure finding to re-prove" };
  // Only a PROVEN-LIVE exposure can be re-proven-closed. A never-live or already-resolved finding has nothing
  // to close here -- closure is the terminal state of a live credential that a real re-check now finds dead.
  if (finding.validationStatus !== "confirmed_live" || finding.status === "resolved") {
    return { closed: false, ran: false, status: "not-proven-live", reason: "the exposure was never proven live (or is already closed); there is nothing to re-prove closed" };
  }

  // The REAL gated re-check (validateBreachCredential gates first via canRunActiveTest; nothing runs unauthorized).
  const res = await validateBreachCredential(orgId, breachFindingId, { provider: input.provider, attempter: input.attempter, environment: input.environment, lockoutThreshold: input.lockoutThreshold, actorId: input.actorId, now });
  if (!res.ran) {
    // DENIED / unavailable / no-exposure: an un-runnable check is NOT a closure. Honest un-closed.
    const status = res.status === "denied" ? "denied" : res.status === "unavailable" ? "unavailable" : "no-exposure";
    return { closed: false, ran: false, status, reason: `the re-check did not run (${res.status}); the exposure stays honestly un-closed, never silently closed: ${res.reason}` };
  }
  if (res.accepted) {
    return { closed: false, ran: true, status: "still-live", reason: "the leaked credential is STILL accepted on the authorized login; it stays proven-live (rotation not yet effective) -- NOT closed" };
  }

  // NOT-ACCEPTED after a real gated re-check of a proven-live credential: the credential is dead. Close it,
  // recording breach-reproof evidence (no secret) and clearing the live flag. This is the ONLY closure path.
  await prisma.insight.update({ where: { id: finding.id }, data: { status: "resolved", resolvedAt: now, validationStatus: null, resolutionEvidence: breachClosureEvidence(now) } });
  await recordAudit({ orgId, actorType: "argus", action: "breach-exposure.reproven-closed", entityType: "insight", entityId: finding.id, after: { outcome: "not-accepted", reproof: true, note: "the previously-proven-live leaked credential is no longer accepted on a real gated re-check" } });
  return { closed: true, ran: true, status: "re-proven-closed", reason: "the previously-proven-live leaked credential was re-checked through the governor and is no longer accepted; the exposure is re-proven-closed on this real re-proof" };
}

/*
 * Phase 3.2 -- the credential-exposure lifecycle READER for a scope. FINGERPRINT-SAFE BY CONSTRUCTION: it
 * reads ONLY breach-FINDING metadata (the Insight's own lifecycle fields + the client-safe title), and NEVER
 * a BreachExposure fingerprint or any secret. In the CLIENT scope it returns that org's per-finding lifecycle
 * detail; in the ESTATE scope it returns per-client COUNTS and estate-wide exposure-type PATTERNS only -- no
 * single client's finding titles or lifecycle detail cross the boundary. validatorAvailable defaults to
 * whether a breach-intel source is wired (the repo default is FALSE -> every un-checked exposure reads
 * honest-unavailable, never a fabricated closed). It moves NO posture score.
 */
export type CredentialExposureItem = { findingId: string; title: string; severity: string; firstSeenAt: string } & CredentialExposureLifecycle;
export type CredentialExposureCounts = { total: number; exposed: number; provenLive: number; closed: number; unverified: number };
export type CredentialExposureClientRollup = { clientId: string; clientName: string } & CredentialExposureCounts;
export type CredentialExposureView = {
  scope: "client" | "estate";
  validatorAvailable: boolean;
  counts: CredentialExposureCounts;
  items: CredentialExposureItem[]; // client scope: per-finding detail. estate scope: [] (no cross-client detail)
  rollup: CredentialExposureClientRollup[]; // estate scope: per-client counts. client scope: []
  patterns: { exposureType: string; count: number }[]; // estate scope: estate-wide type distribution (counts only)
};

const emptyCounts = (): CredentialExposureCounts => ({ total: 0, exposed: 0, provenLive: 0, closed: 0, unverified: 0 });
function tallyCounts(c: CredentialExposureCounts, lc: CredentialExposureLifecycle): void {
  c.total++;
  if (lc.stage === "proven-live") c.provenLive++;
  else if (lc.stage === "re-proven-closed") c.closed++;
  else if (lc.unverified) c.unverified++;
  else c.exposed++;
}

export async function credentialExposureLifecycleForScope(
  orgId: string,
  scope: ActiveScope,
  opts: { validatorAvailable?: boolean; now?: Date } = {}
): Promise<CredentialExposureView> {
  const validatorAvailable = opts.validatorAvailable ?? breachProviderFromEnv().configured;
  // Include resolved so a re-proven-closed exposure remains visible as an earned closure (never disappears).
  const statuses: ("open" | "acknowledged" | "resolved")[] = ["open", "acknowledged", "resolved"];

  if (scope.kind === "client") {
    const findings = await prisma.insight.findMany({
      where: { orgId, status: { in: statuses }, sourceAgent: BREACH_AGENT, entityType: "client", entityId: scope.clientId },
      select: { id: true, title: true, severity: true, status: true, validationStatus: true, validationAttemptedAt: true, resolutionEvidence: true, createdAt: true },
      orderBy: { createdAt: "asc" },
    });
    const counts = emptyCounts();
    const items: CredentialExposureItem[] = findings.map((f) => {
      const lc = credentialExposureLifecycle(f, validatorAvailable);
      tallyCounts(counts, lc);
      return { findingId: f.id, title: f.title, severity: f.severity, firstSeenAt: f.createdAt.toISOString(), ...lc };
    });
    return { scope: "client", validatorAvailable, counts, items, rollup: [], patterns: [] };
  }

  // ESTATE: per-client counts + estate-wide patterns; NO per-finding detail, NO fingerprint, NO secret.
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const byId = new Map(clients.map((c) => [c.id, c.name]));
  const findings = await prisma.insight.findMany({
    where: { orgId, status: { in: statuses }, sourceAgent: BREACH_AGENT, entityType: "client", entityId: { in: clients.map((c) => c.id) } },
    select: { entityId: true, status: true, validationStatus: true, validationAttemptedAt: true, resolutionEvidence: true },
  });
  const counts = emptyCounts();
  const perClient = new Map<string, CredentialExposureCounts>();
  for (const f of findings) {
    const lc = credentialExposureLifecycle(f, validatorAvailable);
    tallyCounts(counts, lc);
    let c = perClient.get(f.entityId);
    if (!c) { c = emptyCounts(); perClient.set(f.entityId, c); }
    tallyCounts(c, lc);
  }
  const rollup: CredentialExposureClientRollup[] = [...perClient.entries()]
    .map(([clientId, c]) => ({ clientId, clientName: byId.get(clientId) ?? "unknown", ...c }))
    .sort((a, b) => b.provenLive - a.provenLive || b.total - a.total);
  // Estate-wide exposure-type distribution (counts only, no client attribution, no fingerprint).
  const grouped = await prisma.breachExposure.groupBy({ by: ["exposureType"], where: { orgId }, _count: { _all: true } });
  const patterns = grouped.map((g) => ({ exposureType: g.exposureType, count: g._count._all })).sort((a, b) => b.count - a.count);
  return { scope: "estate", validatorAvailable, counts, items: [], rollup, patterns };
}
