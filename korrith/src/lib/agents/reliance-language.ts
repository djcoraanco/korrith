import { createHash } from "node:crypto";

/*
 * Phase 5 -- RELIANCE LANGUAGE (single, versioned, counsel-reviewed source).
 *
 * The one place the reliance wording lives. It governs what a relying party (an underwriter, a procurement
 * or third-party-risk team) may rely on when they read a Korrith Trust Bundle. It is a PLACEHOLDER pending
 * legal review; counsel finalises the wording HERE, in one place, and bumps `version`. The content hash is
 * derived from the text and travels with every bundle, so the exact wording relied upon is always provable
 * and a silent edit is detectable. This mirrors the versioned active-testing consent / authorization-consent
 * pattern (a single exported constant + a content hash + a version).
 *
 * NOTE ON THE FRAMING GUARD: this module is the ONE place certification/guarantee vocabulary may appear, and
 * only in DISCLAIMING form ("this is not a guarantee"). The Phase-5 anti-overpromise framing guard
 * (framingViolations) scans the channel FRAMING copy and is NOT applied to this legal block; the framing-guard
 * test excludes this file by design.
 */

// PLACEHOLDER pending legal review. Bump `version` whenever the text changes; the hash re-derives and travels
// with every bundle. Pattern: <phase>-reliance-<yyyy-mm>-draft-N.
export const RELIANCE_LANGUAGE_TEMPLATE = {
  version: "phase5-reliance-2026-07-draft-1",
  text: [
    "Reliance language (PLACEHOLDER pending legal review).",
    "",
    "This bundle is an ASSESSMENT of validated evidence as of the stated issue date and for the stated scope. It is not a certification, guarantee, warranty, or promise of any future state or outcome, and it does not itself make the assessed organization secure or compliant.",
    "Reliance is placed on the INDEPENDENTLY VERIFIABLE PROOF accompanying this bundle, not on Korrith's word. Each attestation and each proof carries a signature and a hash chain you can recompute and verify yourself, with no Korrith account, using the public verifier. Verify before you rely.",
    "Each claim is bounded to EXACTLY what was tested and proven, as of the stated date, for the stated scope. A matter that was not tested reads as unavailable, never as clean; a detected-but-unvalidated finding is not a proven one.",
    "Posture is expressed by Korrith's Layer-1 posture score and by the validated-exposure evidence. The score is a transparent, reconstructable measure of the assessed Layer-1 checks only; it is not an aggregate risk, insurance, or vendor rating, and nothing here should be read as one.",
    "A relying party should pin Korrith's published signing-key fingerprint and confirm freshness: an attestation past its signed validity window reads expired, and a superseded or revoked one reads as such.",
    "This placeholder will be replaced by the counsel-reviewed final wording in one place (this module); its version and content hash travel with every bundle so the exact wording relied upon is always provable.",
  ].join("\n"),
} as const;

// The deterministic content hash of the reliance text. Recorded/carried so an acknowledgment or a shared
// bundle is provably tied to the precise wording shown, and a silent alteration is detectable.
export function relianceContentHash(text: string = RELIANCE_LANGUAGE_TEMPLATE.text): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// The reliance block as it travels in a Trust Bundle: version + hash + the exact text.
export type RelianceBlock = { version: string; hash: string; text: string };

export function relianceBlock(): RelianceBlock {
  return { version: RELIANCE_LANGUAGE_TEMPLATE.version, hash: relianceContentHash(), text: RELIANCE_LANGUAGE_TEMPLATE.text };
}
