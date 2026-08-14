import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildReportModel } from "@/lib/report/model";
import { verifyAttestation, sharedFromRow, type SharedAttestation, type VerifyStatus } from "@/lib/agents/attestation-verifier";
import { proofReplaysForScope, replayProof, verifyProofReplay, type ProofReplayArtifact, type ReplayVerdict } from "@/lib/agents/proof-replay";
import { buildNonExposureClaims } from "@/lib/agents/non-exposure-attestation";
import { relianceBlock, relianceContentHash, type RelianceBlock } from "@/lib/agents/reliance-language";
import { owaspAgenticForScope, type AgentSafetyPosture } from "@/lib/agents/agent-safety-posture";

/*
 * Phase 5 -- TRUST CENTER. The channel / relying-party surfaces (5.1 underwriter, 5.2 TPRM). This module
 * COMPOSES what already exists -- the Phase-1 attestation + verifier, the 4.4 proof-replay, the validated-
 * exposure assurance ledger, the Layer-1 posture score, and the compliance-evidence mapping -- into a self-
 * contained, independently-verifiable TRUST BUNDLE. It builds no new engine and no new signal, and it derives
 * on read (nothing is persisted here; the attestation is issued by the holder on the Attestations page).
 *
 * THE VALUE PROPOSITION IS "VERIFY, DON'T TRUST": the bundle carries the signed attestation, the self-contained
 * proof-replay artifacts, the reliance language (versioned + hash-bound), and the pinned signing-key
 * fingerprint. A relying party re-verifies every piece on its own cryptographic merits (Ed25519 + hash chain)
 * with NO Korrith account, via verifyTrustBundle -- pure crypto, no database.
 *
 * ANTI-OVERPROMISE (load-bearing honesty): a relying party makes a financial decision off these surfaces, so
 * the framing must never imply a certification, guarantee, warranty, or an invented aggregate rating.
 * framingViolations is a STRUCTURAL guard (enforced by a build-failing test) over the channel FRAMING copy;
 * the reliance language governs reliance; the posture score stays Layer-1-only and is surfaced as-is (no new
 * score, no rating). Honest states throughout: proven vs detected vs unavailable, clean only where proved.
 * SCORE-SAFE: read-only; it moves no posture score.
 */

export type TrustLens = "underwriter" | "tprm";

// ===== ANTI-OVERPROMISE FRAMING GUARD =====
// Banned certification/guarantee/rating vocabulary in the CHANNEL FRAMING copy. Honest-state words
// (proven/detected/unavailable/attested/verifiable/assessment) are fine; assertions of a certification,
// guarantee, or an invented aggregate rating are not. This is applied to FRAMING copy only -- never to the
// reliance language or the compliance mapping disclaimer, which legitimately DISCLAIM these terms.
const FRAMING_BANNED: { re: RegExp; term: string }[] = [
  { re: /\bcertified\b/i, term: "certified" },
  { re: /\bcertification\b/i, term: "certification" },
  { re: /\bguarantee(?:d|s|ing)?\b/i, term: "guarantee" },
  { re: /\bwarrant(?:y|ies|ed)\b/i, term: "warranty" },
  { re: /\binsured\b/i, term: "insured" },
  { re: /\binsurance score\b/i, term: "insurance score" },
  { re: /\btrust (?:score|rating)\b/i, term: "trust rating" },
  { re: /\bvendor (?:score|rating)\b/i, term: "vendor score" },
  { re: /\brisk score\b/i, term: "risk score" },
  { re: /\bcompliant\b/i, term: "compliant (as an assertion)" },
  { re: /\b(?:is|are|fully|proven|provably|now|100%|completely) secure\b/i, term: "secure (as an assertion)" },
  // X2 -- recovery-overpromise vocabulary. Recovery claims are relying-party-sensitive (a buyer/insurer could
  // rely on "recoverable"); recovery is proven PER PATH where a restore-test passed, never a blanket claim.
  { re: /\bransomware-proof\b/i, term: "ransomware-proof (as an assertion)" },
  { re: /\b(?:fully|completely|100%|always|guaranteed) recoverable\b/i, term: "recoverable (as a blanket assertion)" },
  { re: /\bdata is safe\b/i, term: "data is safe (as an assertion)" },
  // X3 -- audit-CONCLUSION vocabulary (the highest-stakes line: an auditor relies on the audit-evidence
  // surface). Korrith provides EVIDENCE toward controls; only a qualified auditor concludes a control is
  // satisfied / the org compliant / certified / audit-passed. "compliant" and "certified/certification" are
  // banned above; add "satisfied" (as a control assertion), "audit-passed", and a compliance score/grade.
  { re: /\bsatisfied\b/i, term: "satisfied (as a control assertion)" },
  { re: /\baudit[- ]passed\b/i, term: "audit-passed (as an assertion)" },
  { re: /\bcompliance (?:score|grade|percentage|rating)\b/i, term: "compliance score/grade" },
  // D7 -- positioning puffery + full-chain-coverage implication + "coming soon" teaser framing. The underground
  // chain shows HONEST PARTIAL coverage: a feed-gated stage is a factual boundary, never "coming soon"; the
  // chain never implies full coverage; and Korrith does not crawl markets (so "we crawl" is a false claim).
  { re: /\bmost comprehensive\b/i, term: "most comprehensive (puffery)" },
  { re: /\bbest[- ]in[- ]class\b/i, term: "best-in-class (puffery)" },
  { re: /\bunmatched\b/i, term: "unmatched (puffery)" },
  { re: /\bfull[- ](?:chain[- ])?coverage\b/i, term: "full coverage (implied full-chain)" },
  { re: /\bcomplete (?:dark[- ]web|underground|chain)[- ](?:coverage|monitoring)\b/i, term: "complete coverage (implied full-chain)" },
  { re: /\bwe crawl\b/i, term: "we crawl (false -- Korrith correlates, it does not crawl)" },
  { re: /\bcoming soon\b/i, term: "coming soon (teaser on a factual boundary)" },
  // X1c -- asserting a tool/skill malicious/compromised WITHOUT evidence (unvetted != malicious). An unvetted /
  // unknown-provenance tool is an observable FACT; malicious/compromised is a CLAIM requiring real evidence, so
  // "presumed/assumed/likely malicious" is an overclaim (unvetted rounded up to malicious).
  { re: /\b(?:presumed|assumed|likely|probably) (?:malicious|compromised)\b/i, term: "presumed-malicious (unvetted asserted malicious without evidence)" },
  // X1d -- AI-governance-CONCLUSION vocabulary. "compliant"/"certified" above already ban "EU AI Act compliant"
  // / "ISO 42001 certified"; add the "ready"/"meets" overclaims. Korrith evidences TOWARD AI-governance
  // controls; it never asserts EU-AI-Act / ISO-42001 / NIST-AI-RMF conformance (EU AI Act is regulatory).
  { re: /\bAI[- ]Act[- ]ready\b/i, term: "AI-Act-ready (an AI-governance conformance assertion)" },
  { re: /\bmeets the AI Act\b/i, term: "meets the AI Act (an AI-governance conformance assertion)" },
];

// Returns a list of overpromise violations in a piece of FRAMING copy (empty = clean). A build-failing test
// asserts the channel framing is clean AND that this guard BITES on a certification/guarantee word.
export function framingViolations(text: string): string[] {
  const out: string[] = [];
  for (const b of FRAMING_BANNED) if (b.re.test(text)) out.push(`overpromise vocabulary: "${b.term}"`);
  return out;
}

// ===== TYPES =====
export type TrustPosture = {
  score: number | null; // Layer-1-only, surfaced as-is (never redefined, never an aggregate rating)
  grade: string | null;
  band: "green" | "amber" | "red" | null;
  provenExposures: number; // actively validated (proven-exploitable + re-open + remediated ledger rows)
  detectedUnvalidated: number; // kept SEPARATE; never shown as proven
  provenClosed: number; // closed on a real re-validation only
  testedAbsent: number; // proof-of-non-exposure (a real verifying re-scan proved it absent)
  custodyChainIntact: boolean;
  compliance: { framework: string; evidencedControls: number; totalControls: number; gapControls: number }[];
  complianceDisclaimer: string; // mapping-not-certification (a legal block; NOT framing copy)
};

// The self-contained, independently-verifiable packet a holder shares with a relying party.
export type TrustBundle = {
  version: "korrith-trust-bundle-1";
  lens: TrustLens;
  scopeLabel: string;
  scopeKind: "estate" | "client";
  issuedAt: string;
  publicKeyId: string; // the signing-key fingerprint a relying party pins
  attestation: SharedAttestation; // the signed posture attestation (or portfolio attestation for estate)
  proofReplays: ProofReplayArtifact[]; // self-contained, offline-verifiable proofs
  reliance: RelianceBlock; // versioned + hash-bound reliance language
  posture: TrustPosture; // honest posture summary (counts/states only)
  // Korrith's OWN agent-safety self-attestation (OWASP Agentic Top 10), carried so it travels with the
  // bundle. Unlike the attestation/proofs, it is NOT Ed25519-signed: it is CHECKABLE-BY-READING -- each
  // claim links to a named source file and (where one exists) a covering test the reader can open. The
  // gaps (partial / not-addressed) travel verbatim; a relying party sees exactly what we do not fully
  // address.
  agentSafety: AgentSafetyPosture;
};

export type TrustBundleVerification = {
  attestation: { status: VerifyStatus; genuine: boolean; reason: string };
  proofs: { index: number; verdict: ReplayVerdict; contentHashOk: boolean | null; chainLinkOk: boolean; signatureOk: boolean; keyPinOk: boolean; reason: string }[];
  relianceHashOk: boolean; // the reliance text still hashes to its carried hash (unaltered)
  keyPinned: boolean; // an expected key was supplied AND matched
  allGenuine: boolean; // attestation genuine + every proof valid + reliance intact + (if a pin was given) pinned
  // A STRUCTURAL (not cryptographic) check of the carried agent-safety self-attestation: it covers all ten
  // OWASP Agentic items and every addressed/partial control carries a non-empty evidence reference. This is
  // deliberately kept SEPARATE from allGenuine (which is crypto): the agent-safety claims are checkable by
  // opening the linked code/tests, not by re-verifying a signature.
  agentSafetyEvidenceIntact: boolean;
};

export type LensFraming = { headline: string; subcopy: string; bullets: string[] };

export type TrustCenterView = {
  lens: TrustLens;
  scopeLabel: string;
  scopeKind: "estate" | "client";
  framing: LensFraming;
  posture: TrustPosture;
  reliance: RelianceBlock;
  agentSafety: AgentSafetyPosture; // Korrith's own agent-safety self-attestation (always present; a constant self-posture, not gated on an issued attestation)
  attestationPresent: boolean;
  bundle: TrustBundle | null; // null (honest-empty) until the holder has issued an attestation
  verify: TrustBundleVerification | null; // the in-app, key-pinned verification of the bundle (crypto visible)
  empty: boolean;
};

// The primary lens for a scope: an estate (MSSP book) is assembled for an underwriter; a single client
// (one vendor) is assembled for a third-party-risk team. Both framings are shown over the same evidence.
export function primaryLensForScope(scope: ActiveScope): TrustLens {
  return scope.kind === "estate" ? "underwriter" : "tprm";
}

// ===== LENS FRAMING (channel copy; MUST be clean of overpromise vocabulary -- asserted by the guard) =====
export function lensFraming(lens: TrustLens, scopeKind: "estate" | "client"): LensFraming {
  if (lens === "underwriter") {
    return {
      headline: "Underwriter view: a verifiable, priceable posture",
      subcopy: scopeKind === "estate"
        ? "A current, scope-bound portfolio posture an underwriter can price against and verify independently. Reliance is on the proof you can re-verify yourself, not on Korrith's word."
        : "A current, scope-bound posture an underwriter can price against and verify independently, for this organization. Reliance is on the proof you can re-verify yourself, not on Korrith's word.",
      bullets: [
        "Validated-exposure evidence: proven-exploitable, proven-closed, and detected-but-unvalidated kept separate.",
        "The Layer-1 posture score, surfaced as-is: a transparent measure of the assessed Layer-1 checks, not a rating.",
        "Every attestation and proof is independently re-verifiable, with no Korrith account.",
        "Clean only where a scan proved it; unavailable where untested.",
      ],
    };
  }
  return {
    headline: "Third-party-risk view: verify a vendor's posture",
    subcopy: scopeKind === "estate"
      ? "A counts-only portfolio picture for a third-party-risk team, mapped to framework requirements and independently verifiable. No single client's data is shown."
      : "Verify this vendor's posture against signed evidence, independently, and map it to your framework. You see only what the vendor shared.",
    bullets: [
      "Attested posture mapped to SOC 2 / ISO 27001 / PCI DSS / HIPAA, with honest gaps where there is no evidence.",
      "Every attestation and proof is independently re-verifiable, with no Korrith account.",
      "Proven versus detected versus unavailable, never a blanket clean.",
      "Scope-bound to this vendor; no other client's data is shown.",
    ],
  };
}

// The FRAMING text a build-failing test scans for overpromise (excludes the reliance + compliance disclaimers,
// which are legal blocks that legitimately disclaim these terms).
export function framingTextOf(view: Pick<TrustCenterView, "framing">): string {
  return [view.framing.headline, view.framing.subcopy, ...view.framing.bullets].join("\n");
}

// ===== COMPOSITION =====
const scopeKeyOf = (scope: ActiveScope): string => (scope.kind === "client" ? `client:${scope.clientId}` : "estate");

// Build the honest posture summary from the SAME scope-bound report model the report renders (so the numbers
// agree), plus the proof-of-non-exposure count. Read-only; boundary-safe (the report model is scope-bound).
async function buildPosture(orgId: string, orgName: string, scope: ActiveScope): Promise<TrustPosture> {
  const rm = await buildReportModel(orgId, orgName, scope);
  const provenClosed = rm.assurance.closedLoop.find((c) => c.state === "proven_closed")?.count ?? 0;
  const nonExposure = await buildNonExposureClaims(orgId, scope);
  return {
    score: rm.postureScore,
    grade: rm.postureGrade,
    band: rm.postureBand,
    provenExposures: rm.assurance.ledgerCount,
    detectedUnvalidated: rm.assurance.detectedUnvalidated,
    provenClosed,
    testedAbsent: nonExposure.length,
    custodyChainIntact: rm.assurance.chain.intact,
    compliance: rm.compliancePacks.frameworks.map((f) => ({ framework: f.framework, evidencedControls: f.evidencedControls, totalControls: f.totalControls, gapControls: f.gapControls })),
    complianceDisclaimer: rm.compliancePacks.disclaimer,
  };
}

// Assemble the Trust Center view for a scope + lens: the honest posture, the reliance block, and -- when the
// holder has issued an attestation -- the self-contained bundle and its in-app (key-pinned) verification.
// Derive-on-read: nothing is persisted here.
export async function buildTrustCenter(orgId: string, orgName: string, scope: ActiveScope, lens: TrustLens, opts: { now?: Date } = {}): Promise<TrustCenterView> {
  const now = opts.now ?? new Date();
  const scopeKind = scope.kind;
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate portfolio";
  const framing = lensFraming(lens, scopeKind);
  const reliance = relianceBlock();
  const posture = await buildPosture(orgId, orgName, scope);
  // Korrith's own agent-safety self-attestation (a constant self-posture about our reasoning agent; scope
  // only labels it). Always present -- it does not depend on the holder having issued an attestation.
  const agentSafety = owaspAgenticForScope(scope);

  // Read the holder's latest active posture attestation for this scope (issued on the Attestations page).
  const scopeKey = scopeKeyOf(scope);
  const attKind = scope.kind === "client" ? "client" : "estate-portfolio";
  const attRow = await prisma.attestation.findFirst({ where: { orgId, scopeKey, kind: attKind, status: "active" }, orderBy: { issuedAt: "desc" }, select: { id: true, kind: true, body: true, contentHash: true, signature: true, algorithm: true, postQuantum: true, publicKey: true, publicKeyId: true } });

  if (!attRow) {
    return { lens, scopeLabel, scopeKind, framing, posture, reliance, agentSafety, attestationPresent: false, bundle: null, verify: null, empty: true };
  }

  const attestation = sharedFromRow(attRow);

  // The self-contained, offline-verifiable proof-replay artifacts (most recent few).
  const replayList = await proofReplaysForScope(orgId, scope);
  const proofReplays: ProofReplayArtifact[] = [];
  for (const p of replayList.proofs.slice(-5).reverse()) {
    const r = await replayProof(orgId, scope, p.seq, { now });
    if (r.artifact) proofReplays.push(r.artifact);
  }

  const bundle: TrustBundle = {
    version: "korrith-trust-bundle-1",
    lens,
    scopeLabel,
    scopeKind,
    issuedAt: now.toISOString(),
    publicKeyId: attRow.publicKeyId,
    attestation,
    proofReplays,
    reliance,
    posture,
    agentSafety,
  };

  // In-app verification, pinned to this bundle's own key, so the surface can show that the verdict is
  // crypto-derived (not asserted).
  const verify = await verifyTrustBundle(bundle, { expectedPublicKeyId: attRow.publicKeyId });

  return { lens, scopeLabel, scopeKind, framing, posture, reliance, agentSafety, attestationPresent: true, bundle, verify, empty: false };
}

// The STRUCTURAL integrity of a carried agent-safety self-attestation: it must cover all ten OWASP Agentic
// items and every addressed/partial control must carry at least one evidence reference (a bare checkmark is
// rejected). This is a checkable structural property, NOT a cryptographic verification -- a relying party
// confirms the underlying claims by opening the linked source files and tests. Pure; no IO.
export function agentSafetyEvidenceIntact(posture: AgentSafetyPosture): boolean {
  if (posture.controls.length !== 10) return false;
  return posture.controls.every((c) =>
    c.state === "not-addressed" ? true : Array.isArray(c.evidence) && c.evidence.length > 0,
  );
}

// INDEPENDENT verification of a shared bundle. PURE crypto, NO database, NO Korrith account: verifies the
// attestation offline, re-verifies every proof-replay artifact, and confirms the reliance text is unaltered.
// A relying party SHOULD pass expectedPublicKeyId (Korrith's published signing-key fingerprint) so a bundle
// signed by a different key is rejected. Safe for the public /verify route (it writes nothing and reads only
// the pasted bundle).
export async function verifyTrustBundle(bundle: TrustBundle, opts: { expectedPublicKeyId?: string } = {}): Promise<TrustBundleVerification> {
  const attV = await verifyAttestation(bundle.attestation, { ledger: false, expectedPublicKeyId: opts.expectedPublicKeyId });
  const proofs = bundle.proofReplays.map((a, i) => {
    const v = verifyProofReplay(a, { expectedPublicKeyId: opts.expectedPublicKeyId });
    return { index: i, verdict: v.verdict, contentHashOk: v.contentHashOk, chainLinkOk: v.chainLinkOk, signatureOk: v.signatureOk, keyPinOk: v.keyPinOk, reason: v.reason };
  });
  const relianceHashOk = relianceContentHash(bundle.reliance.text) === bundle.reliance.hash;
  const keyPinned = !!opts.expectedPublicKeyId && bundle.attestation.publicKeyId === opts.expectedPublicKeyId;
  const allGenuine = attV.genuine && proofs.every((p) => p.verdict === "valid") && relianceHashOk && (opts.expectedPublicKeyId ? keyPinned : true);
  // The carried agent-safety self-attestation is structurally intact (all ten items, evidence present on
  // every addressed/partial control). Kept SEPARATE from allGenuine -- it is checkable-by-reading, not crypto.
  const agentSafetyEvidenceIntactResult = !!bundle.agentSafety && agentSafetyEvidenceIntact(bundle.agentSafety);
  return { attestation: { status: attV.status, genuine: attV.genuine, reason: attV.reason }, proofs, relianceHashOk, keyPinned, allGenuine, agentSafetyEvidenceIntact: agentSafetyEvidenceIntactResult };
}
