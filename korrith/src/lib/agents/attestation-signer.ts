/*
 * Attestation SIGNER seam (V1: move the signing key off the app DB to a Tailscale-only signing host).
 *
 * The signing key never lives in this process. A Signer takes the canonical bytes and returns a signature plus
 * the ACTIVE public identity (so the embedded public key always matches the key that signed). The production
 * implementation is RemoteSigner, which calls the narrow signing host over the tailnet; there is NO local-key
 * Signer in the production graph, so a "remote failed -> sign locally" fallback CANNOT exist (that fallback is
 * the silent-substitution bug in a new costume). Dev/test inject a fake via setSignerForTests (refused in
 * production). Same factory discipline as getRateLimitStore().
 *
 * HARD-FAIL, NEVER MINT: the three failure modes are distinct, each logged distinctly, and none ever creates or
 * substitutes a key:
 *   - AttestationKeyAbsentError  -- no active AttestationKey row (provisioning never ran, or the row was lost).
 *   - SignerUnreachableError     -- the remote signer is unreachable / unconfigured / errored.
 *   - SignerKeyMismatchError     -- the signer signed under a different kid than the active DB record (drift).
 */

// The signer's answer: the signature AND the active public identity it signed under.
export type SignResult = {
  signature: string; // base64
  publicKey: string; // SPKI PEM of the verifying key
  publicKeyId: string; // sha256(publicKey) -- the kid a relying party pins
  algorithm: string; // "ed25519"
  postQuantum: boolean;
};

export interface Signer {
  sign(canonicalBytes: Buffer): Promise<SignResult>;
}

// ---- distinguishable, never-mint failures -------------------------------------------------------------------

export class AttestationKeyAbsentError extends Error {
  constructor(orgId: string) {
    super(`no active attestation key for org ${orgId}; refusing to sign (a key is NEVER minted on the signing path)`);
    this.name = "AttestationKeyAbsentError";
  }
}
export class SignerUnreachableError extends Error {
  constructor(reason: string) {
    super(`attestation signer unreachable: ${reason}; refusing to sign (no local fallback)`);
    this.name = "SignerUnreachableError";
  }
}
export class SignerKeyMismatchError extends Error {
  constructor(orgId: string, expectedKid: string, gotKid: string) {
    super(`signer key mismatch for org ${orgId}: active record is ${expectedKid} but the signer signed under ${gotKid}; refusing to persist`);
    this.name = "SignerKeyMismatchError";
  }
}

// Structured logs (mirrors sweep-log.ts / rate-limit.ts plain console lines), so the three modes are
// distinguishable in the logs without leaking key material.
export function logSignerAbsent(orgId: string): void {
  console.warn(`[attestation-sign] KEY-ABSENT org=${orgId} -- no active key; signing refused, no key minted`);
}
export function logSignerUnreachable(reason: string): void {
  console.warn(`[attestation-sign] SIGNER-UNREACHABLE reason=${reason} -- signing refused, no local fallback`);
}
export function logSignerKidMismatch(orgId: string, expectedKid: string, gotKid: string): void {
  console.warn(`[attestation-sign] KID-DRIFT org=${orgId} expected=${expectedKid} got=${gotKid} -- signing refused`);
}

// ---- RemoteSigner: the ONLY production Signer ---------------------------------------------------------------

// Calls the narrow signing host: POST <url>/sign { payloadB64 } with a bearer credential, over the tailnet.
// Any transport error, timeout, non-200, or unparseable body is a SignerUnreachableError -- it never degrades
// to a local signature.
export class RemoteSigner implements Signer {
  constructor(private readonly url: string, private readonly credential: string, private readonly timeoutMs = 4000) {}

  async sign(canonicalBytes: Buffer): Promise<SignResult> {
    let res: Response;
    try {
      res = await fetch(`${this.url.replace(/\/+$/, "")}/sign`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${this.credential}` },
        body: JSON.stringify({ payloadB64: canonicalBytes.toString("base64") }),
        signal: AbortSignal.timeout(this.timeoutMs),
        cache: "no-store",
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      logSignerUnreachable(reason);
      throw new SignerUnreachableError(reason);
    }
    if (!res.ok) {
      logSignerUnreachable(`HTTP ${res.status}`);
      throw new SignerUnreachableError(`HTTP ${res.status}`);
    }
    let body: Partial<SignResult>;
    try {
      body = (await res.json()) as Partial<SignResult>;
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      logSignerUnreachable(`unparseable response: ${reason}`);
      throw new SignerUnreachableError(`unparseable response: ${reason}`);
    }
    if (!body.signature || !body.publicKey || !body.publicKeyId) {
      logSignerUnreachable("response missing signature/publicKey/publicKeyId");
      throw new SignerUnreachableError("response missing signature/publicKey/publicKeyId");
    }
    return {
      signature: body.signature,
      publicKey: body.publicKey,
      publicKeyId: body.publicKeyId,
      algorithm: body.algorithm ?? "ed25519",
      postQuantum: body.postQuantum ?? false,
    };
  }
}

// ---- the factory (no local fallback) ------------------------------------------------------------------------

// A test/dev-injected signer. NEVER settable in production (see setSignerForTests). This is the only non-remote
// Signer reference, and it lives behind a production guard so it cannot be the runtime signer.
let injectedSigner: Signer | null = null;

// Return the active Signer. In production this is ALWAYS a RemoteSigner built from env; if the env is absent it
// throws (fail closed) rather than signing locally. Dev/test may inject a fake first.
export function getSigner(): Signer {
  if (injectedSigner && process.env.NODE_ENV !== "production") return injectedSigner;
  const url = process.env.KORRITH_SIGNER_URL;
  const credential = process.env.KORRITH_SIGNER_CREDENTIAL;
  if (!url || !credential) {
    logSignerUnreachable("KORRITH_SIGNER_URL / KORRITH_SIGNER_CREDENTIAL not configured");
    throw new SignerUnreachableError("KORRITH_SIGNER_URL / KORRITH_SIGNER_CREDENTIAL not configured");
  }
  return new RemoteSigner(url, credential);
}

// Dev/test only: install a fake Signer. Refused in production so no code path can install a local-key signer at
// runtime -- the structural guarantee behind "no local fallback in production".
export function setSignerForTests(signer: Signer): void {
  if (process.env.NODE_ENV === "production") throw new Error("setSignerForTests is refused in production");
  injectedSigner = signer;
}
export function resetSignerForTests(): void {
  if (process.env.NODE_ENV === "production") throw new Error("resetSignerForTests is refused in production");
  injectedSigner = null;
}
