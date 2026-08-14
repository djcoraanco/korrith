import { createHash, verify as cryptoVerify } from "node:crypto";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { canonicalize, getActiveAttestationKey } from "@/lib/agents/posture-attestation";
import { getSigner, AttestationKeyAbsentError, SignerUnreachableError, SignerKeyMismatchError, logSignerKidMismatch } from "@/lib/agents/attestation-signer";
import { verifyForensicCustody } from "@/lib/agents/forensic-custody";

/*
 * Phase 4.4 -- PROOF REPLAY. Replay a past validation exactly as it was recorded (the what / who / when / how,
 * with its evidence) from the tamper-evident custody chain, and verify its integrity -- so a third party can
 * INDEPENDENTLY confirm the proof is genuine WITHOUT trusting Korrith. Composes the Phase-1 verifier (the
 * Ed25519 attestation key + canonicalize) and the hash-chained custody ledger (forensic-custody); it rebuilds
 * neither.
 *
 * PURE VERIFICATION (load-bearing): replay RE-CHECKS stored evidence only. It recomputes hashes, verifies the
 * custody chain links, and verifies an Ed25519 signature. It re-executes NOTHING live -- no validator, no
 * canRunActiveTest, no probe, no re-attack. It reads and does cryptography; it acts on no target.
 *
 * INDEPENDENT VERIFIABILITY (load-bearing): a replay produces a SELF-CONTAINED artifact carrying the proof
 * record + its integrity hashes (contentHash, the prior-link, chainHash) + an Ed25519 signature over the
 * canonical record + the embedded public key (pinnable via publicKeyId = sha256(publicKey)). verifyProofReplay
 * recomputes those hashes and verifies the signature with NO database and NO Korrith account -- it stands on
 * public cryptography (sha256 + Ed25519), not on Korrith's assertion.
 *
 * HONEST STATES: a genuine proof replays VALID; a tampered/altered proof replays INVALID (a content-hash
 * mismatch, a broken chain link, or a failed signature -- the hash chain breaks and is DETECTABLE); an absent
 * or unreadable proof reads UNABLE-TO-VERIFY (honest-undetermined). NEVER a fabricated valid: a proof for a
 * non-event has no signed custody record, so it cannot be forged to replay valid.
 * 4.5 INVARIANT: replay re-checks integrity and reflects only what the record proves; it asserts no proof
 * stronger than the recorded evidence. SCORE-SAFE: read-only; it moves no posture score.
 */

function sha256(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
const scopeLabelOf = (scope: ActiveScope): string => (scope.kind === "client" ? scope.clientName : "estate");

export const REPLAY_VERSION = "korrith-proof-replay-1";
export const REPLAY_DISCLAIMER =
  "This is a REPLAY of a past validation from Korrith's tamper-evident custody chain. Its integrity is verifiable on the proof's own cryptographic merits -- recompute the content hash, check the chain link, and verify the Ed25519 signature with the embedded public key -- with no Korrith account and no trust in Korrith's assertion. It is a custody record for audit/legal/dispute support, not a legal attestation.";

export type ReplayVerdict = "valid" | "invalid" | "unable-to-verify";

// The reconstructed proof record: what / who / when / how, its evidence (references + hashes only, never a
// secret), the source-proof hash it binds to, and the custody integrity hashes -- everything needed to
// recompute the integrity independently.
export type ProofReplayRecord = {
  seq: number;
  source: string; // validated-evidence | phishing
  entryType: string; // WHAT (validated | closed | reopened | sent | ...)
  backingRef: string; // WHAT was proven (the finding / simulation id)
  proofTitle: string | null; // the finding title (human what), null for a phishing/absent source
  collectedBy: string; // WHO
  method: string; // HOW
  collectedAt: string; // WHEN (ISO)
  refId: string; // the ledger event id this entry traces to
  sourceHash: string; // the source proof's content hash (needed to recompute the custody content hash)
  evidence: Record<string, unknown> | null; // the recorded validation evidence (references/hashes only)
  // Integrity (recomputable from the fields above):
  contentHash: string; // sha256(source|entryType|refId|backingRef|collectedBy|method|collectedAt|sourceHash)
  priorTraceHash: string; // the prior chainHash this entry links to
  chainHash: string; // sha256(priorTraceHash + contentHash)
};

// The self-contained, independently-verifiable replay artifact: the record + an Ed25519 signature over it.
export type ProofReplayArtifact = {
  version: string;
  scopeLabel: string;
  disclaimer: string;
  record: ProofReplayRecord;
  algorithm: string;
  postQuantum: boolean;
  publicKey: string;
  publicKeyId: string;
  signature: string; // Ed25519 over canonicalize({ version, scopeLabel, record })
};

export type ProofReplayResult = {
  verdict: ReplayVerdict;
  reason: string;
  // The integrity components (each independently checkable):
  contentHashOk: boolean | null; // the record's fields recompute to its content hash (null = source archived)
  chainLinkOk: boolean; // chainHash == sha256(priorTraceHash + contentHash)
  chainIntact: boolean; // the full custody chain up to this entry verifies end to end
  brokenAtSeq: number | null;
  signatureOk: boolean;
  record: ProofReplayRecord | null;
  artifact: ProofReplayArtifact | null; // the self-contained artifact a third party can verify offline
};

// The canonical content-hash formula, IDENTICAL to forensic-custody's, so a recompute proves the record is
// faithful to its fields.
const contentHashOfRecord = (r: Pick<ProofReplayRecord, "source" | "entryType" | "refId" | "backingRef" | "collectedBy" | "method" | "collectedAt" | "sourceHash">): string =>
  sha256(`${r.source}|${r.entryType}|${r.refId}|${r.backingRef}|${r.collectedBy}|${r.method}|${r.collectedAt}|${r.sourceHash}`);

const signedPayload = (a: Pick<ProofReplayArtifact, "version" | "scopeLabel" | "record">): string =>
  canonicalize({ version: a.version, scopeLabel: a.scopeLabel, record: a.record });

// Derive the source-proof hash + evidence for a custody entry (from the assurance event -> its finding, or the
// phishing event). Read-only; references + hashes only (validationEvidence never carries a plaintext secret).
async function sourceOf(orgId: string, entry: { source: string; refId: string }): Promise<{ sourceHash: string; proofTitle: string | null; evidence: Record<string, unknown> | null } | null> {
  if (entry.source === "validated-evidence") {
    const ev = await prisma.assuranceEvidenceEvent.findFirst({ where: { orgId, id: entry.refId }, select: { refId: true, contentHash: true } });
    if (!ev) return null;
    const finding = await prisma.insight.findFirst({ where: { orgId, id: ev.refId }, select: { title: true, validationEvidence: true } });
    return { sourceHash: ev.contentHash, proofTitle: finding?.title ?? null, evidence: (finding?.validationEvidence as Record<string, unknown> | null) ?? null };
  }
  const pe = await prisma.phishingCustodyEvent.findFirst({ where: { orgId, id: entry.refId }, select: { contentHash: true } });
  if (!pe) return null;
  return { sourceHash: pe.contentHash, proofTitle: null, evidence: null };
}

// INDEPENDENT verification: recompute the record's content hash + chain link from the artifact itself and
// verify the Ed25519 signature with the embedded key. NO database, NO Korrith account -- pure cryptography.
// A relying party SHOULD pass expectedPublicKeyId (Korrith's published key fingerprint): a self-consistent
// artifact only proves it was signed by SOME key; the pin proves it is genuinely KORRITH's proof. Without a
// pin a forger could sign a fabricated record with their OWN key and pass internal consistency -- so a
// non-event forges to "valid" ONLY absent a pin; under the pin it needs a real signature by Korrith's private
// key, which a forger does not hold (embedding Korrith's public key + id cannot yield a valid signature).
export function verifyProofReplay(artifact: ProofReplayArtifact, opts: { expectedPublicKeyId?: string } = {}): { verdict: ReplayVerdict; reason: string; contentHashOk: boolean; chainLinkOk: boolean; signatureOk: boolean; keyPinOk: boolean } {
  const r = artifact.record;
  if (!r) return { verdict: "unable-to-verify", reason: "the artifact carries no record", contentHashOk: false, chainLinkOk: false, signatureOk: false, keyPinOk: false };
  const contentHashOk = contentHashOfRecord(r) === r.contentHash;
  const chainLinkOk = sha256(r.priorTraceHash + r.contentHash) === r.chainHash;
  const keyOk = sha256(artifact.publicKey) === artifact.publicKeyId;
  const keyPinOk = opts.expectedPublicKeyId ? artifact.publicKeyId === opts.expectedPublicKeyId : true;
  let signatureOk = false;
  try {
    signatureOk = keyOk && cryptoVerify(null, Buffer.from(signedPayload(artifact)), artifact.publicKey, Buffer.from(artifact.signature, "base64"));
  } catch {
    signatureOk = false;
  }
  if (!contentHashOk) return { verdict: "invalid", reason: "the record does not hash to its content hash (a field was altered)", contentHashOk, chainLinkOk, signatureOk, keyPinOk };
  if (!chainLinkOk) return { verdict: "invalid", reason: "the chain link is broken (content or chain hash altered)", contentHashOk, chainLinkOk, signatureOk, keyPinOk };
  if (!keyOk) return { verdict: "invalid", reason: "the public key fingerprint does not match its key id (untrusted key)", contentHashOk, chainLinkOk, signatureOk, keyPinOk };
  if (!keyPinOk) return { verdict: "invalid", reason: "the signing key is not the pinned key (signed by a key other than the expected Korrith key)", contentHashOk, chainLinkOk, signatureOk, keyPinOk };
  if (!signatureOk) return { verdict: "invalid", reason: "the signature does not verify (tampered, or signed by a different key)", contentHashOk, chainLinkOk, signatureOk, keyPinOk };
  return { verdict: "valid", reason: "the record recomputes, the chain link holds, and the signature verifies under the pinned key (independently, no Korrith account)", contentHashOk, chainLinkOk, signatureOk, keyPinOk };
}

// Replay ONE past proof from the custody chain: reconstruct its record, verify its integrity (content hash +
// chain link + full-chain intact + signature), and produce the self-contained signed artifact. Pure
// verification -- runs no live action. An absent entry reads unable-to-verify, never a fabricated valid.
export async function replayProof(orgId: string, scope: ActiveScope, seq: number, opts: { now?: Date } = {}): Promise<ProofReplayResult> {
  const scopeKey = scope.kind === "client" ? `client:${scope.clientId}` : "estate";
  const rows = await prisma.forensicCustodyEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" } });
  const idx = rows.findIndex((r) => r.seq === seq);
  if (idx < 0) return { verdict: "unable-to-verify", reason: `no proof recorded at seq ${seq} in this scope's custody chain (honest-undetermined, never a fabricated valid)`, contentHashOk: null, chainLinkOk: false, chainIntact: false, brokenAtSeq: null, signatureOk: false, record: null, artifact: null };
  const row = rows[idx];
  const priorTraceHash = idx > 0 ? rows[idx - 1].chainHash : "";

  const src = await sourceOf(orgId, { source: row.source, refId: row.refId });
  const record: ProofReplayRecord = {
    seq: row.seq,
    source: row.source,
    entryType: row.entryType,
    backingRef: row.backingRef,
    proofTitle: src?.proofTitle ?? null,
    collectedBy: row.collectedBy,
    method: row.method,
    collectedAt: row.collectedAt.toISOString(),
    refId: row.refId,
    sourceHash: src?.sourceHash ?? "",
    evidence: src?.evidence ?? null,
    contentHash: row.contentHash,
    priorTraceHash,
    chainHash: row.chainHash,
  };

  // Integrity: (a) field integrity -- recompute the content hash from the fields (needs the source hash; null
  // when the source proof is archived); (b) the chain link; (c) the full chain to this entry.
  const contentHashOk = src ? contentHashOfRecord(record) === row.contentHash : null;
  const chainLinkOk = sha256(priorTraceHash + row.contentHash) === row.chainHash;
  const chain = await verifyForensicCustody(orgId, scope);
  const chainIntact = chain.intact || (chain.brokenAtSeq != null && chain.brokenAtSeq > seq); // intact up to and including this entry

  // Sign the self-contained artifact with the estate Ed25519 key (the same key the attestations are signed
  // with), so a third party can verify it offline. Signing is DELEGATED to the Signer seam (the private key
  // lives on the signing host, never here); the active public record is read get-only.
  //
  // HONEST DEGRADE (NOT a fabricated valid, and NOT a suppressed tamper): replay is a READ/verify operation.
  // If the signer is unavailable (absent key, unreachable host, or kid drift) we CANNOT produce the signed
  // artifact -- but the DETERMINISTIC integrity checks (contentHashOk / chainLinkOk / chainIntact) already ran
  // ABOVE, so their result must NOT be discarded. Precedence, same rule as S1 file-integrity (a real tamper
  // wins over unavailable): a detected tamper reads INVALID even with the signer down (the tamper is the
  // finding; the outage is a footnote); only a DETERMINISTICALLY-INTACT proof whose signature alone could not
  // be produced reads UNABLE-TO-VERIFY. This keeps report rendering resilient to a signer outage without ever
  // masking a tamper. (Issuing an attestation -- signAndPersistAttestation -- still HARD-FAILS instead.)
  let artifact: ProofReplayArtifact | null = null;
  let signatureOk = false;
  try {
    const key = await getActiveAttestationKey(orgId);
    const partial = { version: REPLAY_VERSION, scopeLabel: scopeLabelOf(scope), record };
    const signed = await getSigner().sign(Buffer.from(signedPayload(partial)));
    if (signed.publicKeyId !== key.publicKeyId) {
      logSignerKidMismatch(orgId, key.publicKeyId, signed.publicKeyId);
      throw new SignerKeyMismatchError(orgId, key.publicKeyId, signed.publicKeyId);
    }
    artifact = { ...partial, disclaimer: REPLAY_DISCLAIMER, algorithm: key.algorithm, postQuantum: key.postQuantum, publicKey: key.publicKey, publicKeyId: key.publicKeyId, signature: signed.signature };
    signatureOk = verifyProofReplay(artifact).signatureOk;
  } catch (err) {
    if (err instanceof AttestationKeyAbsentError || err instanceof SignerUnreachableError || err instanceof SignerKeyMismatchError) {
      const base = { contentHashOk, chainLinkOk, chainIntact, brokenAtSeq: chain.brokenAtSeq, signatureOk: false, record, artifact: null };
      const note = " The signed artifact could not be produced (attestation signing unavailable).";
      // 1) DETECTED TAMPER WINS -- the deterministic checks already ran; do not mask a tamper behind the outage.
      if (contentHashOk === false) return { verdict: "invalid", reason: "the custody record does not hash to its content hash: a stored field was altered (tamper detected)." + note, ...base };
      if (!chainLinkOk) return { verdict: "invalid", reason: "the custody chain link is broken at this entry (content or chain hash altered; tamper detected)." + note, ...base };
      if (!chainIntact) return { verdict: "invalid", reason: `the custody chain is broken at or before this entry (broken at seq ${chain.brokenAtSeq}); the proof cannot be trusted.` + note, ...base };
      // 2) Deterministically INTACT, but the signature alone could not be produced -> honest-undetermined.
      return { verdict: "unable-to-verify", reason: "the deterministic integrity checks pass, but attestation signing is unavailable so this proof cannot be re-signed for independent verification right now (honest-undetermined, never a fabricated valid)", ...base };
    }
    throw err;
  }

  // Verdict: any detected tamper -> invalid; all integrity intact -> valid.
  let verdict: ReplayVerdict;
  let reason: string;
  if (contentHashOk === false) { verdict = "invalid"; reason = "the custody record does not hash to its content hash: a stored field was altered (tamper detected)"; }
  else if (!chainLinkOk) { verdict = "invalid"; reason = "the custody chain link is broken at this entry (content or chain hash altered; tamper detected)"; }
  else if (!chainIntact) { verdict = "invalid"; reason = `the custody chain is broken at or before this entry (broken at seq ${chain.brokenAtSeq}); the proof cannot be trusted`; }
  else if (!signatureOk) { verdict = "invalid"; reason = "the replay artifact signature does not verify (tamper detected)"; }
  else { verdict = "valid"; reason = "the proof replays genuine: the record hashes intact, the chain link holds, the chain is intact to this entry, and the signature verifies"; }

  return { verdict, reason, contentHashOk, chainLinkOk, chainIntact, brokenAtSeq: chain.brokenAtSeq, signatureOk, record, artifact };
}

export type ProofReplaySummary = { seq: number; entryType: string; backingRef: string; collectedBy: string; collectedAt: string };
export type ProofReplayListView = { scopeLabel: string; empty: boolean; proofs: ProofReplaySummary[] };

// The list of past proofs available to replay for a scope, from the per-scope custody chain (boundary-safe;
// honest-empty when there is no validated evidence). Read-only.
export async function proofReplaysForScope(orgId: string, scope: ActiveScope): Promise<ProofReplayListView> {
  const scopeKey = scope.kind === "client" ? `client:${scope.clientId}` : "estate";
  const rows = await prisma.forensicCustodyEvent.findMany({ where: { orgId, scopeKey }, orderBy: { seq: "asc" }, select: { seq: true, entryType: true, backingRef: true, collectedBy: true, collectedAt: true } });
  return { scopeLabel: scopeLabelOf(scope), empty: rows.length === 0, proofs: rows.map((r) => ({ seq: r.seq, entryType: r.entryType, backingRef: r.backingRef, collectedBy: r.collectedBy, collectedAt: r.collectedAt.toISOString() })) };
}
