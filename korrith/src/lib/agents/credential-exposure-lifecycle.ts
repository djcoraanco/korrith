/*
 * Phase 3.2 -- the credential-exposure LIFECYCLE over the existing breach-exposure detection and the gated
 * credential validation. It correlates a client's already-detected, FINGERPRINT-ONLY breach exposures into
 * a grounded, honest assurance loop:
 *   exposed -> validation-proposed -> proven-live / checked-not-live -> re-proven-closed
 *
 * SECRET-NEVER-PERSISTED (load-bearing, by construction): this module reads ONLY a breach finding's own
 * lifecycle fields (status, validationStatus, validationAttemptedAt, resolutionEvidence) and a boolean for
 * whether the "prove if live" validator is configured. It NEVER touches a secret, a plaintext, or even a
 * fingerprint -- the whole lifecycle is derived from finding metadata. There is no path here through which a
 * credential could be stored.
 *
 * HONEST STATES (load-bearing): a closure is asserted ONLY on a real re-proof (the previously-proven-live
 * leaked credential was re-checked through the governor and is no longer accepted, recorded as breach-reproof
 * resolution evidence). An un-re-proven or failed/denied re-check reads honestly as still-exposed/unverified,
 * NEVER silently closed. When the validator is unavailable the check reads "unavailable" (honest-unavailable),
 * never a fabricated "closed" or "clean". It is an ASSESSMENT: it moves no posture score.
 */

// The lifecycle position of one credential exposure. "exposed" is the general "it is out there" state; a
// gated validation can prove it live (armed) or re-prove it dead (closed).
export type CredentialExposureStage = "exposed" | "proven-live" | "re-proven-closed";

// The honest state of the last "prove if live" check on this exposure. "unavailable" (no validator wired) is
// distinct from "checked-not-live" (a real gated check ran and the credential did not work): the first is
// unknown, the second is a verified negative.
export type CredentialCheckState = "unchecked" | "proposed" | "proven-live" | "checked-not-live" | "unavailable";

export type CredentialExposureLifecycle = {
  stage: CredentialExposureStage;
  check: CredentialCheckState;
  armed: boolean; // proven-live: a leaked credential proven STILL ACCEPTED -- the urgent state
  unverified: boolean; // could not prove live/dead (no validator wired) -- honest-unavailable, NEVER closed
};

// The resolution-evidence marker that a closure was earned by a REAL breach re-proof (a gated re-check that
// found the previously-proven-live credential no longer accepted). Only a resolution carrying this marker is
// a "re-proven-closed" -- a plain resolve (or any other closure) is NOT read as a credential-exposure closure.
export function isBreachClosureEvidence(resolutionEvidence: unknown): boolean {
  return !!(resolutionEvidence && typeof resolutionEvidence === "object" && (resolutionEvidence as { breachReproof?: unknown }).breachReproof === true);
}

// Build the breach-reproof resolution evidence. No secret, no plaintext, no fingerprint -- only the honest
// fact that a real gated re-check found the credential dead, and when.
export function breachClosureEvidence(now: Date): Record<string, unknown> {
  return {
    breachReproof: true,
    reCheckedAt: now.toISOString(),
    outcome: "not-accepted",
    note: "the previously-proven-live leaked credential was re-checked through the governor and is no longer accepted (dead after rotation); the exposure is re-proven-closed. The corpus copy of the old credential remains a historical fact; only its being LIVE is closed.",
  };
}

// Pure: derive the lifecycle from a breach finding's own metadata + whether a validator is available.
// GROUNDED: proven-live only on a real gated confirmation; re-proven-closed only on the real breach-reproof
// resolution; a real-but-unconfirmed check reads "checked-not-live"; no validator wired reads "unavailable"
// (never closed). Never fabricates a closure.
export function credentialExposureLifecycle(
  i: { status: string; validationStatus: string | null; validationAttemptedAt: Date | null; resolutionEvidence: unknown },
  validatorAvailable: boolean
): CredentialExposureLifecycle {
  // re-proven-closed: resolved via a REAL breach re-proof (never any other close).
  if (i.status === "resolved" && isBreachClosureEvidence(i.resolutionEvidence)) {
    return { stage: "re-proven-closed", check: "checked-not-live", armed: false, unverified: false };
  }
  // proven-live: a real gated check ACCEPTED the leaked credential.
  if (i.validationStatus === "confirmed_live") {
    return { stage: "proven-live", check: "proven-live", armed: true, unverified: false };
  }
  // a real gated check RAN but did not confirm: the credential did not work (stale). The exposure remains.
  if (i.validationAttemptedAt != null) {
    return { stage: "exposed", check: "checked-not-live", armed: false, unverified: false };
  }
  // not checked yet: a validator being wired means a gated check is proposed; otherwise it is honest-unavailable.
  if (validatorAvailable) return { stage: "exposed", check: "proposed", armed: false, unverified: false };
  return { stage: "exposed", check: "unavailable", armed: false, unverified: true };
}

// A short honest label for a lifecycle, for findings/recommendations/UI. Never renders "closed" for an
// unverified exposure.
export function credentialExposureLabel(lc: CredentialExposureLifecycle): string {
  if (lc.stage === "re-proven-closed") return "re-proven-closed (the leaked credential is proven dead)";
  if (lc.stage === "proven-live") return "proven live (the leaked credential is still accepted -- rotate now)";
  if (lc.check === "checked-not-live") return "exposed; a gated check found the credential not currently accepted";
  if (lc.check === "unavailable") return "exposed; not verified (no breach-intel/validator wired) -- unknown, never assumed closed";
  return "exposed; a gated validation is proposed";
}
