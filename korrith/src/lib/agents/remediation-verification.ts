import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { isBreachClosureEvidence } from "@/lib/agents/credential-exposure-lifecycle";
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
 * The remediation verification loop (Stage 1 source). It COMPOSES the existing engines -- it does not
 * rebuild them:
 *   - the finding lifecycle (Insight.status / resolvedAt / resolutionEvidence / validationStatus / the
 *     on-demand retest provenance lastRetestAt / lastRetestOutcome),
 *   - the retest engine (remediation-retest.ts) and the authorization gate it already routes through
 *     (validateFinding -> canRunActiveTest); this reader is READ-ONLY over the recorded outcomes and
 *     issues no probe,
 *   - the breach re-proof marker (credential-exposure-lifecycle.isBreachClosureEvidence),
 *   - the signer + custody + attestation infrastructure (posture-attestation.signAndPersistAttestation,
 *     forensic-custody) -- NO parallel signer,
 *   - and NonExposureClaim as the bounded-claim template.
 *
 * It turns scanning into assurance: an honest four-state verdict per remediated finding, and -- on a real
 * proven-closed only -- a signed, custody-anchored, BOUNDED proof-of-remediation.
 *
 * THE HONESTY CRUX (type-level, by construction):
 *   - PROVEN-CLOSED IS UNREPRESENTABLE WITHOUT A REAL RE-VALIDATION. The proven-closed variant carries a
 *     MANDATORY ReValidationRef, and it is built ONLY through provenClosed() (the sole constructor) which
 *     runtime-asserts the ref is real. No other variant carries that ref. A human-marked-fixed finding is
 *     claimed-fixed-unverified, never proven-closed.
 *   - THE HONEST SCOPE BOUNDARY falls out of the data: the only re-validation markers that exist are a
 *     passing re-scan (verifyingScanEventId, produced by Layer 1/2 sweeps) and a gated breach re-proof
 *     (breachReproof). No other Layer 3 type produces either, so a reachability / exposed-service /
 *     attack-path / exploit finding is STRUCTURALLY unable to reach proven-closed here -- it honestly reads
 *     re-validation-failed (still live) or could-not-re-validate. This is an honest boundary, not hidden.
 *   - THE "re-validated"-MEANS-STILL-LIVE TRAP: the retest engine records lastRetestOutcome "re-validated"
 *     when a gated Layer 3 re-check finds the exposure STILL LIVE (the fix did not work). This reader maps
 *     that to re-validation-failed, NEVER to a close.
 *   - NO SCORE MOVE: read-only of the findings, custody and audit trail.
 */

function sha256hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
function scopeKeyOf(scope: ActiveScope): string {
  return scope.kind === "client" ? `client:${scope.clientId}` : "estate";
}
function obj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" ? (v as Record<string, unknown>) : {};
}

export const REMEDIATION_DISCLAIMER =
  "This is a verifiable proof-of-remediation: each entry states that ONE specific exposure was found on a stated date and PROVEN-CLOSED on a stated date by a real re-validation (a passing re-scan for an outside-in finding, or a gated re-check for a leaked credential), with that re-validation as evidence. It is bounded to EXACTLY what was re-validated, NOT a blanket remediation claim and NOT a claim about anything not re-validated. A finding merely marked fixed, or still exposed on re-validation, is NEVER a proof-of-remediation. It is an ASSESSMENT for assurance support, NOT a certification, guarantee or warranty. Every entry traces to a real re-validation and custody entry.";

// ---- the four-state discriminated reader ----------------------------------------------------------

// The ONLY evidence that admits a proven-closed. A passing re-scan (Layer 1/2) or a gated breach re-proof
// (Layer 3 leaked credential). There is no third kind, which is exactly why other Layer 3 types cannot
// reach proven-closed.
export type ReValidationRef =
  | { kind: "sweep-reverify"; verifyingScanEventId: string }
  | { kind: "breach-reproof"; reCheckedAt: string };

export type RemediationVerificationState =
  | "proven-closed"
  | "claimed-fixed-unverified"
  | "re-validation-failed"
  | "could-not-re-validate";

// Reasons a re-validation could not run. "unconfirmed" is an honest fourth value the retest engine actually
// produces (a gated re-check ran but could not re-confirm) -- it is could-not-re-validate, never a close.
export type CouldNotReason = "gate-denied" | "scan-unavailable" | "unsupported" | "unconfirmed";

export type RemediationVerification =
  | { state: "proven-closed"; foundAt: Date | null; provenClosedAt: Date; reValidation: ReValidationRef }
  | { state: "claimed-fixed-unverified"; markedFixedAt: Date | null; note: string }
  | { state: "re-validation-failed"; reRanAt: Date; stillExposed: { via: "sweep-still-present" | "gated-re-check-still-live"; detail: string } }
  | { state: "could-not-re-validate"; reason: CouldNotReason; at: Date | null };

// The SOLE CONSTRUCTOR for proven-closed + the runtime backstop: proven-closed is unrepresentable without a
// real, non-empty re-validation reference. Nothing else in this module builds a { state: "proven-closed" }.
function provenClosed(reValidation: ReValidationRef, foundAt: Date | null, provenClosedAt: Date): RemediationVerification {
  const real =
    (reValidation.kind === "sweep-reverify" && reValidation.verifyingScanEventId.length > 0) ||
    (reValidation.kind === "breach-reproof" && reValidation.reCheckedAt.length > 0);
  if (!real) {
    throw new Error("remediation-verification: proven-closed requires a real re-validation reference (backstop)");
  }
  return { state: "proven-closed", foundAt, provenClosedAt, reValidation };
}

type FindingRow = {
  id: string;
  title: string;
  severity: string;
  sourceAgent: string;
  entityType: string;
  entityId: string;
  status: string;
  createdAt: Date;
  eventId: string | null;
  validatedAt: Date | null;
  resolvedAt: Date | null;
  validationStatus: string | null;
  validationEvidence: unknown;
  resolutionEvidence: unknown;
  lastRetestAt: Date | null;
  lastRetestOutcome: string | null;
};

function verifyingScanIdOf(resolutionEvidence: unknown): string | null {
  const v = obj(resolutionEvidence).verifyingScanEventId;
  return typeof v === "string" && v.length > 0 ? v : null;
}
function reCheckedAtOf(resolutionEvidence: unknown): string {
  const v = obj(resolutionEvidence).reCheckedAt;
  return typeof v === "string" ? v : "";
}
function foundAtOf(r: FindingRow): Date | null {
  return r.validatedAt ?? r.createdAt ?? null;
}

/*
 * The pure classifier. Given a finding row and the last gate-denied retest time (from the audit trail),
 * produce the honest state. Order is load-bearing:
 *  1. resolved + a REAL re-validation marker -> proven-closed (via the sole constructor).
 *  2. resolved WITHOUT a real re-validation marker -> claimed-fixed-unverified (supersede / manual / initiative).
 *  3. still open + a gate-denied retest more recent than any stamped retest -> could-not-re-validate: gate-denied.
 *  4. still open + a stamped retest outcome -> mapped honestly (re-validated => still-live => re-validation-failed).
 *  5. otherwise -> could-not-re-validate: unsupported (a remediation-relevant finding with no usable signal).
 */
export function assessRemediation(r: FindingRow, lastDeniedAt: Date | null): RemediationVerification {
  const res = r.resolutionEvidence;

  if (r.status === "resolved") {
    const v = verifyingScanIdOf(res);
    if (v) return provenClosed({ kind: "sweep-reverify", verifyingScanEventId: v }, foundAtOf(r), r.resolvedAt ?? r.createdAt);
    if (isBreachClosureEvidence(res)) return provenClosed({ kind: "breach-reproof", reCheckedAt: reCheckedAtOf(res) }, foundAtOf(r), r.resolvedAt ?? r.createdAt);
    // Resolved, but not by a targeted re-validation of the same check (a supersede, a manual close, a fix
    // initiative). Honest: claimed-fixed-unverified, NEVER proven-closed.
    const superseded = typeof obj(res).supersededBy === "string" && (obj(res).supersededBy as string).length > 0;
    const note = superseded
      ? "resolved by a superseding observation, not by re-running the specific validation that found it"
      : "marked fixed without re-running the specific validation that found it";
    return { state: "claimed-fixed-unverified", markedFixedAt: r.resolvedAt, note };
  }

  // Still open / acknowledged. A gate-denied re-validation (recorded only in the audit trail, never stamped
  // as an outcome) reads could-not-re-validate: gate-denied -- never a silent close.
  if (lastDeniedAt && (!r.lastRetestAt || lastDeniedAt.getTime() >= r.lastRetestAt.getTime())) {
    return { state: "could-not-re-validate", reason: "gate-denied", at: lastDeniedAt };
  }

  if (r.lastRetestAt) {
    switch (r.lastRetestOutcome) {
      case "still-present":
        return { state: "re-validation-failed", reRanAt: r.lastRetestAt, stillExposed: { via: "sweep-still-present", detail: "the re-scan still reproduces this finding; the fix did not work" } };
      case "re-validated":
        // THE TRAP: a gated Layer 3 re-check recorded "re-validated" means the exposure is STILL LIVE.
        return { state: "re-validation-failed", reRanAt: r.lastRetestAt, stillExposed: { via: "gated-re-check-still-live", detail: "the gated re-validation found the exposure STILL LIVE; the fix did not work" } };
      case "scan-unavailable":
        return { state: "could-not-re-validate", reason: "scan-unavailable", at: r.lastRetestAt };
      case "unconfirmed":
        return { state: "could-not-re-validate", reason: "unconfirmed", at: r.lastRetestAt };
      default:
        return { state: "could-not-re-validate", reason: "unsupported", at: r.lastRetestAt };
    }
  }

  return { state: "could-not-re-validate", reason: "unsupported", at: null };
}

// ---- the scope reader -----------------------------------------------------------------------------

export type RemediationVerificationEntry = {
  findingId: string;
  title: string;
  severity: string;
  sourceAgent: string;
  entityType: string;
  entityId: string;
  verification: RemediationVerification;
};

export type RemediationVerificationModel = {
  scope: "estate" | "client";
  scopeLabel: string;
  entries: RemediationVerificationEntry[];
  summary: Record<RemediationVerificationState, number>;
  empty: boolean;
};

const FINDING_SELECT = {
  id: true,
  title: true,
  severity: true,
  sourceAgent: true,
  entityType: true,
  entityId: true,
  status: true,
  createdAt: true,
  eventId: true,
  validatedAt: true,
  resolvedAt: true,
  validationStatus: true,
  validationEvidence: true,
  resolutionEvidence: true,
  lastRetestAt: true,
  lastRetestOutcome: true,
} as const;

async function scopeSiteIds(orgId: string, scope: ActiveScope): Promise<string[]> {
  if (scope.kind !== "client") return [];
  const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
  return sites.map((s) => s.id);
}

// The remediation-relevant candidate findings: those RESOLVED (a closure to verify) or those with a stamped
// on-demand retest (a re-validation was run). Boundary-bound for a client scope. Gate-denied open findings
// are added separately from the audit trail.
async function candidateFindings(orgId: string, scope: ActiveScope): Promise<FindingRow[]> {
  if (scope.kind === "client") {
    const siteIds = await scopeSiteIds(orgId, scope);
    return prisma.insight.findMany({
      where: {
        orgId,
        AND: [
          { OR: [{ status: "resolved" }, { lastRetestAt: { not: null } }] },
          { OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }] },
        ],
      },
      select: FINDING_SELECT,
      orderBy: { resolvedAt: "desc" },
    });
  }
  return prisma.insight.findMany({
    where: { orgId, OR: [{ status: "resolved" }, { lastRetestAt: { not: null } }] },
    select: FINDING_SELECT,
    orderBy: { resolvedAt: "desc" },
  });
}

// The last gate-denied retest time per finding, from the audit trail (the retest engine records a
// "retest.denied" AuditEvent when the gate refuses; it never stamps an outcome). Read-only.
async function lastDeniedByFinding(orgId: string): Promise<Map<string, Date>> {
  const denials = await prisma.auditEvent.findMany({
    where: { orgId, entityType: "insight", action: "retest.denied" },
    orderBy: { createdAt: "desc" },
    select: { entityId: true, createdAt: true },
    take: 500,
  });
  const map = new Map<string, Date>();
  for (const d of denials) if (!map.has(d.entityId)) map.set(d.entityId, d.createdAt);
  return map;
}

const EMPTY_SUMMARY: Record<RemediationVerificationState, number> = {
  "proven-closed": 0,
  "claimed-fixed-unverified": 0,
  "re-validation-failed": 0,
  "could-not-re-validate": 0,
};

export async function remediationVerificationForScope(orgId: string, scope: ActiveScope): Promise<RemediationVerificationModel> {
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";
  const denied = await lastDeniedByFinding(orgId);
  const candidates = await candidateFindings(orgId, scope);

  // Gate-denied OPEN findings are candidates too (they carry no resolved status and no retest stamp), so
  // fold them in from the denial map, boundary-bound. This is what surfaces could-not-re-validate: gate-denied.
  const seen = new Set(candidates.map((c) => c.id));
  const deniedOpenIds = [...denied.keys()].filter((id) => !seen.has(id));
  if (deniedOpenIds.length) {
    const siteIds = await scopeSiteIds(orgId, scope);
    const extra = await prisma.insight.findMany({
      where: {
        orgId,
        id: { in: deniedOpenIds },
        status: { in: ["open", "acknowledged"] },
        ...(scope.kind === "client" ? { OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }] } : {}),
      },
      select: FINDING_SELECT,
    });
    candidates.push(...extra);
  }

  const summary: Record<RemediationVerificationState, number> = { ...EMPTY_SUMMARY };
  const entries: RemediationVerificationEntry[] = candidates.map((r) => {
    const verification = assessRemediation(r, denied.get(r.id) ?? null);
    summary[verification.state] += 1;
    return { findingId: r.id, title: r.title, severity: r.severity, sourceAgent: r.sourceAgent, entityType: r.entityType, entityId: r.entityId, verification };
  });

  return { scope: scope.kind, scopeLabel, entries, summary, empty: entries.length === 0 };
}

// ---- the bounded proof-of-remediation (reuses the existing signer + custody) ----------------------

// The proof hash binds a remediation claim to EXACTLY this finding, its original test, the found-time,
// scope, and the re-validation, so it cannot be stretched to cover anything else without breaking (the
// NonExposureClaim discipline).
function remediationProofHash(findingId: string, originalTestId: string, foundAt: Date | null, entityType: string, entityId: string, reValidationEventId: string, reValidatedAt: Date): string {
  return sha256hex(`remediated|${findingId}|${originalTestId}|${foundAt ? foundAt.toISOString() : ""}|${entityType}:${entityId}|${reValidationEventId}|${reValidatedAt.toISOString()}`).slice(0, 16);
}

// The original detection/validation reference (best-effort, deterministic): the original probe's event ref
// if recorded, else the finding's creating Event id, else empty. Bound into the proof hash for provenance.
function originalTestIdOf(r: FindingRow): string {
  const ve = obj(r.validationEvidence);
  for (const k of ["eventId", "scanEventId", "probeEventId"] as const) {
    if (typeof ve[k] === "string" && (ve[k] as string).length > 0) return ve[k] as string;
  }
  return r.eventId ?? "";
}

// The re-validation "event" reference for the claim: the verifying scan event (re-scan) or a stable
// breach-reproof marker (the gated re-check that found the credential dead).
function reValidationEventIdOf(reValidation: ReValidationRef): string {
  return reValidation.kind === "sweep-reverify" ? reValidation.verifyingScanEventId : `breach-reproof:${reValidation.reCheckedAt}`;
}

// Build (and persist) the bounded proof-of-remediation claims for a scope: ONLY findings that are
// proven-closed (a real re-validation). Each claim carries its found-date, its re-validation, and a
// custody-chain link. Mirrors buildNonExposureClaims.
export async function buildRemediationClaims(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<AttestationClaim[]> {
  const now = opts.now ?? new Date();
  const scopeKey = scopeKeyOf(scope);
  const candidates = await candidateFindings(orgId, scope);
  const custody = await exportForensicCustody(orgId, scope, { now });
  const custodyByFinding = new Map(custody.entries.filter((e) => e.source === "validated-evidence" && e.entryType === "closed").map((e) => [e.backingRef, e.refId]));

  const claims: AttestationClaim[] = [];
  for (const r of candidates) {
    const v = assessRemediation(r, null); // a proven-closed is resolved, so the denial map is irrelevant here
    if (v.state !== "proven-closed") continue; // proof-of-remediation attaches ONLY to a real proven-closed

    const originalTestId = originalTestIdOf(r);
    const reValidationEventId = reValidationEventIdOf(v.reValidation);
    const reValidatedAt = v.provenClosedAt;
    const foundAt = v.foundAt;
    const proofHash = remediationProofHash(r.id, originalTestId, foundAt, r.entityType, r.entityId, reValidationEventId, reValidatedAt);
    const custodyRef = custodyByFinding.get(r.id) ?? null;

    await prisma.remediationClaim.upsert({
      where: { orgId_scopeKey_findingId_reValidationEventId: { orgId, scopeKey, findingId: r.id, reValidationEventId } },
      create: { orgId, scopeKey, findingId: r.id, exposure: r.title, entityType: r.entityType, entityId: r.entityId, foundAt: foundAt ?? reValidatedAt, reValidationEventId, reValidatedAt, proofHash, custodyRef },
      update: { exposure: r.title, foundAt: foundAt ?? reValidatedAt, reValidatedAt, proofHash, custodyRef },
    });

    const foundLabel = foundAt ? foundAt.toISOString().slice(0, 10) : "(unknown)";
    const via = v.reValidation.kind === "sweep-reverify" ? `re-scan ${reValidationEventId.slice(0, 12)}` : "a gated breach re-check";
    claims.push({
      findingId: r.id,
      title: r.title,
      severity: r.severity,
      phase: "remediation",
      phaseLabel: "proof-of-remediation",
      proven: `this exposure was found on ${foundLabel} and proven-closed on ${reValidatedAt.toISOString().slice(0, 10)} by ${via} (the re-validation no longer reproduces it)`,
      validatedAt: reValidatedAt.toISOString(),
      proofHash,
      custodyRef,
    });
  }
  return claims;
}

// The current proof-of-remediation hashes for a scope (for the verifier's currency check). A claim whose
// hash is no longer here is stale (the exposure reappeared, or the bound no longer holds).
export async function currentRemediationProofHashes(orgId: string, scope: ActiveScope): Promise<Set<string>> {
  const candidates = await candidateFindings(orgId, scope);
  const set = new Set<string>();
  for (const r of candidates) {
    const v = assessRemediation(r, null);
    if (v.state !== "proven-closed") continue;
    const reValidationEventId = reValidationEventIdOf(v.reValidation);
    set.add(remediationProofHash(r.id, originalTestIdOf(r), v.foundAt, r.entityType, r.entityId, reValidationEventId, v.provenClosedAt));
  }
  return set;
}

// The estate proof-of-remediation portfolio: a proven-closed distribution across N clients, counts only, no
// single client's data. Exported so the verifier can re-derive the current counts to detect a stale
// portfolio attestation.
export async function estateRemediationCounts(orgId: string, now: Date): Promise<PortfolioSummary> {
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  let totalProvenClosed = 0;
  const byBand: Record<string, number> = { "0": 0, "1-5": 0, "6+": 0 };
  for (const c of clients) {
    const claims = await buildRemediationClaims(orgId, { kind: "client", clientId: c.id, clientName: c.name }, { now });
    totalProvenClosed += claims.length;
    const bucket = claims.length === 0 ? "0" : claims.length <= 5 ? "1-5" : "6+";
    byBand[bucket] += 1;
  }
  return { clientCount: clients.length, byBand, totalValidatedExposures: 0, totalProvenClosed };
}

// Build, sign and persist a verifiable proof-of-remediation attestation, reusing the SAME signer + custody
// as the posture and non-exposure attestations (no parallel signer). A client scope produces the scope's
// bounded proven-closed claims; an estate scope produces the portfolio proven-closed distribution (counts
// only). Honest-empty when nothing is proven-closed. Read-only of the findings; moves no score.
export async function buildRemediationAttestation(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<SignedAttestation> {
  const now = opts.now ?? new Date();
  const expiresAt = new Date(now.getTime() + attestationTtlMs()).toISOString();
  const custody = await exportForensicCustody(orgId, scope, { now });
  let body: AttestationBody;
  if (scope.kind === "client") {
    const claims = await buildRemediationClaims(orgId, scope, { now });
    body = { version: ATTESTATION_VERSION, kind: "client-remediation", scopeLabel: scope.clientName, issuedAt: now.toISOString(), expiresAt, custodyHead: custody.chain.head ?? "", custodyChainIntact: custody.chain.intact, disclaimer: REMEDIATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: claims.length === 0, claims, portfolio: null };
  } else {
    const portfolio = await estateRemediationCounts(orgId, now);
    body = { version: ATTESTATION_VERSION, kind: "estate-remediation-portfolio", scopeLabel: "estate portfolio", issuedAt: now.toISOString(), expiresAt, custodyHead: custody.chain.head ?? "", custodyChainIntact: custody.chain.intact, disclaimer: REMEDIATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: portfolio.totalProvenClosed === 0, claims: [], portfolio };
  }
  const signed = await signAndPersistAttestation(orgId, scopeKeyOf(scope), body, now);
  if (scope.kind === "client") await prisma.remediationClaim.updateMany({ where: { orgId, scopeKey: scopeKeyOf(scope), attestationId: null }, data: { attestationId: signed.id } });
  return signed;
}
