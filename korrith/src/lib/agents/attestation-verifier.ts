import { createHash, verify as cryptoVerify } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { canonicalize, computeEstatePortfolio, type AttestationBody, type AttestationKind, type SignedAttestation } from "@/lib/agents/posture-attestation";
import { buildAssuranceLedger } from "@/lib/agents/validated-exposure-assurance";
import { deriveAttestationFreshness } from "@/lib/agents/attestation-lifecycle";
import { currentTestedAbsentProofHashes, estateNonExposureCounts } from "@/lib/agents/non-exposure-attestation";
import { currentRemediationProofHashes, estateRemediationCounts } from "@/lib/agents/remediation-verification";

/*
 * Independent verifier (1.2). A way for a third party with NO Korrith account to verify a posture
 * attestation (1.1) and confirm it is genuine, current, and untampered, revealing only what the holder
 * chose to share.
 *
 * THE LINE (load-bearing honesty):
 *   - PROVES-THE-PROOF: the core verification needs NO Korrith account and NO trust in Korrith. It
 *     recomputes the canonical body, checks the content hash, and verifies the Ed25519 signature with
 *     the PUBLIC KEY embedded in (and pinnable from) the shared attestation. Korrith cannot forge a
 *     different attestation; tampering breaks the signature. This stands on the cryptography, not on
 *     Korrith's word.
 *   - PRIVACY-PRESERVING: the verifier sees ONLY what the holder included in the shared attestation
 *     (a client's own body, or the estate portfolio counts). It never reveals the full estate or any
 *     unshared client; the optional ledger cross-check reads the ledger but adds nothing to what is
 *     revealed.
 *   - HONEST RESULT: a genuine attestation verifies as genuine; a tampered one as invalid with the
 *     reason; a stale, revoked or expired one surfaces as such with the reason (the optional, access-
 *     bearing ledger cross-check, e.g. a Korrith public verification service that reveals nothing).
 *   - BOTH PROFILES: the same verifier verifies a client's shared attestation and the MSSP's portfolio
 *     attestation; the portfolio verifies without exposing a single client.
 */

function sha256hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

// The shared attestation: exactly what a holder gives a third party. It carries the scope's OWN body
// (a client's body, or the estate portfolio counts), the signature and the verifying public key. The
// attestationId is optional: present it to a verifier WITH ledger access (a Korrith verification
// service) to additionally confirm currency; the offline core needs only the fields below.
export type SharedAttestation = {
  attestationId?: string;
  kind: AttestationKind;
  body: AttestationBody;
  contentHash: string;
  signature: string;
  algorithm: string;
  postQuantum: boolean;
  publicKey: string;
  publicKeyId: string;
};

// Produce the shareable object from a freshly built attestation (what a holder shares).
export function toSharedAttestation(att: SignedAttestation): SharedAttestation {
  return { attestationId: att.id, kind: att.kind, body: att.body, contentHash: att.contentHash, signature: att.signature, algorithm: att.algorithm, postQuantum: att.postQuantum, publicKey: att.publicKey, publicKeyId: att.publicKeyId };
}

// Map a persisted Attestation row to the offline-verifiable SharedAttestation shape. The neutral composition
// seam the Trust Center (5.1/5.2) and supply-chain assurance (5.3) both reuse; it lives here (not in
// trust-center) so supply-chain-assurance need not import trust-center, keeping model.ts -> supply-chain ->
// verifier free of the model <-> trust-center cycle.
export function sharedFromRow(r: { id: string; kind: string; body: unknown; contentHash: string; signature: string; algorithm: string; postQuantum: boolean; publicKey: string; publicKeyId: string }): SharedAttestation {
  return { attestationId: r.id, kind: r.kind as SharedAttestation["kind"], body: r.body as AttestationBody, contentHash: r.contentHash, signature: r.signature, algorithm: r.algorithm, postQuantum: r.postQuantum, publicKey: r.publicKey, publicKeyId: r.publicKeyId };
}

export type VerifyStatus = "genuine" | "invalid" | "stale" | "revoked" | "expired";
export type VerifyResult = {
  genuine: boolean;
  status: VerifyStatus;
  reason: string;
  signatureValid: boolean;
  integrityValid: boolean;
  ledgerChecked: boolean;
  postQuantum: boolean;
  pqStatus: string;
  // Privacy: ONLY the holder-shared body. The verifier never returns the full estate or any unshared
  // client.
  revealed: AttestationBody;
};

// The offline, no-account core: recompute the canonical body, check the content hash, and verify the
// Ed25519 signature with the embedded public key (whose fingerprint must match publicKeyId). No DB, no
// account, no trust in Korrith.
function coreVerify(shared: SharedAttestation): { signatureValid: boolean; integrityValid: boolean; reason: string } {
  const canonical = canonicalize(shared.body);
  const integrityValid = sha256hex(canonical) === shared.contentHash;
  const keyFingerprintOk = sha256hex(shared.publicKey) === shared.publicKeyId;
  let sigOk = false;
  try {
    sigOk = keyFingerprintOk && cryptoVerify(null, Buffer.from(canonical), shared.publicKey, Buffer.from(shared.signature, "base64"));
  } catch {
    sigOk = false;
  }
  if (!integrityValid) return { signatureValid: sigOk, integrityValid: false, reason: "the content hash does not match the body (tampered)" };
  if (!keyFingerprintOk) return { signatureValid: false, integrityValid, reason: "the public key fingerprint does not match its key id (untrusted key)" };
  if (!sigOk) return { signatureValid: false, integrityValid, reason: "the signature does not verify (tampered, or signed by a different key)" };
  return { signatureValid: true, integrityValid: true, reason: "the signature verifies and the content is intact" };
}

function scopeFromKey(scopeKey: string, scopeLabel: string): ActiveScope {
  if (scopeKey.startsWith("client:")) return { kind: "client", clientId: scopeKey.slice("client:".length), clientName: scopeLabel };
  return { kind: "estate" };
}

// Verify a shared attestation. Without opts.ledger it is the offline, no-account proof check (signature
// + integrity). With opts.ledger (a verifier WITH ledger access, e.g. a Korrith public verification
// service) it ALSO confirms the attestation has not been revoked or expired and that its claims still
// match the current ledger (else stale); the cross-check reveals nothing beyond the holder-shared body.
export async function verifyAttestation(shared: SharedAttestation, opts: { ledger?: boolean; expectedPublicKeyId?: string; now?: Date; context?: string } = {}): Promise<VerifyResult> {
  const now = opts.now ?? new Date();
  const pqStatus = shared.body.pqStatus ?? "";
  const base = (status: VerifyStatus, genuine: boolean, reason: string, ledgerChecked = false): VerifyResult => ({ genuine, status, reason, signatureValid: core.signatureValid, integrityValid: core.integrityValid, ledgerChecked, postQuantum: shared.postQuantum, pqStatus, revealed: shared.body });

  const core = coreVerify(shared);
  if (!core.integrityValid || !core.signatureValid) return base("invalid", false, core.reason);
  if (opts.expectedPublicKeyId && opts.expectedPublicKeyId !== shared.publicKeyId) return base("invalid", false, "the public key fingerprint does not match the expected (pinned) key");

  // Honest expiry is SIGNED into the body, so a third party detects it offline: an expired attestation
  // reads expired, never silently current.
  if (shared.body.expiresAt && new Date(shared.body.expiresAt).getTime() <= now.getTime()) return base("expired", false, "the attestation has expired (its signed validity window has passed)");

  if (!opts.ledger) return base("genuine", true, "the signature verifies and the content is intact (verified offline, no account required)");

  // Ledger cross-check (requires access). Look up the persisted attestation to resolve its scope and
  // current lifecycle status; a verifier without access simply omits this and relies on the proof.
  const rec = shared.attestationId ? await prisma.attestation.findFirst({ where: { id: shared.attestationId }, select: { id: true, orgId: true, scopeKey: true, scopeLabel: true, kind: true, status: true, revokedReason: true, expiresAt: true } }) : null;
  if (!rec) return base("genuine", true, "the signature verifies and the content is intact; the live ledger was not consulted (the attestation is not resolvable here)");

  const record = async (result: VerifyStatus, reason: string) => {
    await prisma.attestationVerification.create({ data: { orgId: rec.orgId, attestationId: rec.id, result, reason, context: opts.context ?? null } });
  };

  if (rec.status === "revoked") { const r = rec.revokedReason ?? "the attestation was revoked"; await record("revoked", r); return base("revoked", false, r, true); }
  if (rec.status === "expired" || (rec.expiresAt && rec.expiresAt.getTime() <= now.getTime())) { const r = "the attestation has expired"; await record("expired", r); return base("expired", false, r, true); }

  const scope = scopeFromKey(rec.scopeKey, rec.scopeLabel);
  if (shared.kind === "client") {
    const ledger = await buildAssuranceLedger(rec.orgId, scope);
    const current = new Set(ledger.map((l) => l.proofHash));
    const missing = shared.body.claims.filter((c) => !current.has(c.proofHash));
    if (missing.length > 0) { const r = `${missing.length} claim(s) are no longer backed by the current ledger; the attestation is stale`; await record("stale", r); return base("stale", false, r, true); }
  } else if (shared.kind === "client-non-exposure") {
    // The negative is still current ONLY if each tested-absent claim still holds (the exposure has not
    // reappeared and the bound is unchanged). A claim whose proof hash is gone is stale.
    const current = await currentTestedAbsentProofHashes(rec.orgId, scope);
    const gone = shared.body.claims.filter((c) => !current.has(c.proofHash));
    if (gone.length > 0) { const r = `${gone.length} tested-absent claim(s) no longer hold (the exposure reappeared or was not re-tested); the non-exposure attestation is stale`; await record("stale", r); return base("stale", false, r, true); }
  } else if (shared.kind === "estate-non-exposure-portfolio") {
    const fresh = await estateNonExposureCounts(rec.orgId, now);
    const signed = shared.body.portfolio;
    if (!signed || fresh.clientCount !== signed.clientCount || (fresh.testedAbsentTotal ?? 0) !== (signed.testedAbsentTotal ?? 0)) { const r = "the portfolio non-exposure distribution has shifted; the attestation is stale"; await record("stale", r); return base("stale", false, r, true); }
  } else if (shared.kind === "client-remediation") {
    // A proof-of-remediation is still current ONLY if each proven-closed claim still holds (the exposure has
    // not reappeared and the re-validation bound is unchanged). A claim whose proof hash is gone is stale.
    const current = await currentRemediationProofHashes(rec.orgId, scope);
    const gone = shared.body.claims.filter((c) => !current.has(c.proofHash));
    if (gone.length > 0) { const r = `${gone.length} proof-of-remediation claim(s) no longer hold (the exposure reappeared or the re-validation no longer matches); the attestation is stale`; await record("stale", r); return base("stale", false, r, true); }
  } else if (shared.kind === "estate-remediation-portfolio") {
    const fresh = await estateRemediationCounts(rec.orgId, now);
    const signed = shared.body.portfolio;
    if (!signed || fresh.clientCount !== signed.clientCount || fresh.totalProvenClosed !== signed.totalProvenClosed) { const r = "the portfolio proof-of-remediation distribution has shifted; the attestation is stale"; await record("stale", r); return base("stale", false, r, true); }
  } else {
    const fresh = await computeEstatePortfolio(rec.orgId, now);
    const signed = shared.body.portfolio;
    if (!signed || fresh.clientCount !== signed.clientCount || fresh.totalValidatedExposures !== signed.totalValidatedExposures || fresh.totalProvenClosed !== signed.totalProvenClosed) { const r = "the portfolio distribution has shifted; the attestation is stale"; await record("stale", r); return base("stale", false, r, true); }
  }

  // Freshness aging applies to the POSITIVE attestations (their validations age); a tested-absent claim's
  // currency is the proof-hash check above. A stale positive attestation reads stale.
  if (shared.kind === "client" || shared.kind === "estate-portfolio") {
    const freshness = await deriveAttestationFreshness(rec.orgId, shared.body, now);
    if (freshness.state === "stale") { await record("stale", freshness.reason); return base("stale", false, freshness.reason, true); }
  }

  await record("genuine", "the signature verifies, the content is intact, and the claims match the current ledger");
  return base("genuine", true, "the signature verifies, the content is intact, and the claims match the current ledger", true);
}
