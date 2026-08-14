"use server";

import { verifyAttestation, type SharedAttestation } from "@/lib/agents/attestation-verifier";
import { verifyProofReplay, type ProofReplayArtifact } from "@/lib/agents/proof-replay";
import { verifyTrustBundle, type TrustBundle } from "@/lib/agents/trust-center";

/*
 * PUBLIC verify action (no account, by design). It runs PURE cryptography over the pasted content: it verifies
 * a Trust Bundle, a bare attestation, or a bare proof-replay artifact offline. It calls NO requireTenant, reads
 * NO database, writes NOTHING, and reveals only what was pasted. Safe to expose unauthenticated: it cannot probe
 * tenant data because it never queries the database (verifyAttestation is called with ledger:false; the proof
 * and bundle verifiers are pure sha256 + Ed25519).
 */

export type PublicVerifyProof = { label: string; verdict: string; contentHashOk: boolean | null; chainLinkOk: boolean; signatureOk: boolean; keyPinOk: boolean; reason: string };
export type PublicVerifyState = {
  ok: boolean;
  message: string;
  kind: "bundle" | "attestation" | "proof" | null;
  overall: "genuine" | "invalid" | "mixed" | null;
  attestation: { status: string; genuine: boolean; reason: string } | null;
  proofs: PublicVerifyProof[];
  reliance: { version: string; hashOk: boolean } | null;
  keyPinned: boolean;
  // X1a -- the carried agent-safety self-attestation (OWASP Agentic Top 10), if the bundle has one. This is a
  // STRUCTURAL, checkable-by-reading summary (evidenceIntact = all ten items present, every addressed/partial
  // one carries an evidence reference), kept SEPARATE from the cryptographic verdict above.
  agentSafety: { addressed: number; partial: number; notAddressed: number; total: number; evidenceIntact: boolean } | null;
} | null;

const fail = (message: string): PublicVerifyState => ({ ok: false, message, kind: null, overall: null, attestation: null, proofs: [], reliance: null, keyPinned: false, agentSafety: null });

export async function verifyPasted(_prev: PublicVerifyState, formData: FormData): Promise<PublicVerifyState> {
  const raw = String(formData.get("payload") ?? "").trim();
  const pin = String(formData.get("expectedPublicKeyId") ?? "").trim() || undefined;
  if (!raw) return fail("Paste a Trust Bundle, an attestation, or a proof artifact to verify.");

  let o: Record<string, unknown>;
  try {
    o = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return fail("That is not valid JSON.");
  }

  // A Trust Bundle (the full relying-party packet).
  if (o.version === "korrith-trust-bundle-1" && o.attestation && Array.isArray(o.proofReplays) && o.reliance) {
    const bundle = o as unknown as TrustBundle;
    const v = await verifyTrustBundle(bundle, { expectedPublicKeyId: pin });
    const overall = v.allGenuine ? "genuine" : (v.attestation.status === "invalid" || v.proofs.some((p) => p.verdict === "invalid")) ? "invalid" : "mixed";
    return {
      ok: true,
      message: v.allGenuine ? "This bundle is genuine: every piece verifies on its own cryptography." : "This bundle did not fully verify. See the per-check detail.",
      kind: "bundle",
      overall,
      attestation: v.attestation,
      proofs: v.proofs.map((p) => ({ label: `proof ${p.index + 1}`, verdict: p.verdict, contentHashOk: p.contentHashOk, chainLinkOk: p.chainLinkOk, signatureOk: p.signatureOk, keyPinOk: p.keyPinOk, reason: p.reason })),
      reliance: { version: bundle.reliance.version, hashOk: v.relianceHashOk },
      keyPinned: v.keyPinned,
      agentSafety: bundle.agentSafety ? { ...bundle.agentSafety.summary, evidenceIntact: v.agentSafetyEvidenceIntact } : null,
    };
  }

  // A bare attestation.
  if (o.body && o.signature && o.publicKey) {
    const shared: SharedAttestation = { attestationId: (o.attestationId as string) ?? (o.id as string), kind: o.kind as SharedAttestation["kind"], body: o.body as SharedAttestation["body"], contentHash: o.contentHash as string, signature: o.signature as string, algorithm: o.algorithm as string, postQuantum: Boolean(o.postQuantum), publicKey: o.publicKey as string, publicKeyId: o.publicKeyId as string };
    const r = await verifyAttestation(shared, { ledger: false, expectedPublicKeyId: pin });
    return { ok: true, message: r.genuine ? "This attestation is genuine (verified offline)." : `This attestation did not verify: ${r.reason}`, kind: "attestation", overall: r.genuine ? "genuine" : "invalid", attestation: { status: r.status, genuine: r.genuine, reason: r.reason }, proofs: [], reliance: null, keyPinned: !!pin && shared.publicKeyId === pin, agentSafety: null };
  }

  // A bare proof-replay artifact.
  if (o.record && o.signature && o.publicKey) {
    const artifact = o as unknown as ProofReplayArtifact;
    const r = verifyProofReplay(artifact, { expectedPublicKeyId: pin });
    return { ok: true, message: r.verdict === "valid" ? "This proof is valid (verified offline)." : `This proof did not verify: ${r.reason}`, kind: "proof", overall: r.verdict === "valid" ? "genuine" : r.verdict === "invalid" ? "invalid" : "mixed", attestation: null, proofs: [{ label: "proof", verdict: r.verdict, contentHashOk: r.contentHashOk, chainLinkOk: r.chainLinkOk, signatureOk: r.signatureOk, keyPinOk: r.keyPinOk, reason: r.reason }], reliance: null, keyPinned: !!pin && artifact.publicKeyId === pin, agentSafety: null };
  }

  return fail("Unrecognized content. Paste a Korrith Trust Bundle, an attestation, or a proof-replay artifact.");
}
