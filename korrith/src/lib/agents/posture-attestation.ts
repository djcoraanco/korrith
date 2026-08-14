import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import {
  getSigner,
  AttestationKeyAbsentError,
  SignerKeyMismatchError,
  logSignerAbsent,
  logSignerKidMismatch,
} from "@/lib/agents/attestation-signer";
import type { ActiveScope } from "@/lib/profile";
import { buildAssuranceLedger, buildAssurance } from "@/lib/agents/validated-exposure-assurance";
import { exportForensicCustody } from "@/lib/agents/forensic-custody";
import { currentPostureForScope } from "@/lib/posture-current";

/*
 * Verifiable posture attestation. A signed object that states ONLY ledger-backed validated state for a
 * scope, anchored to the forensic custody chain, so the proof is portable and a third party can verify
 * it (1.2) without a Korrith account.
 *
 * THE LINE (load-bearing honesty):
 *   - LEDGER-BACKED ONLY: every claim is a real validated-exposure ledger entry, carrying its proof hash
 *     and a link into the forensic custody chain. Nothing is asserted that the ledger does not support;
 *     an untested or detected-but-unvalidated item never becomes a claim.
 *   - ASSESSMENT, NOT A GUARANTEE: it is an assessment for assurance support, never a certification,
 *     guarantee or warranty (the disclaimer is an honest negation). Honest-empty when there is no
 *     validated state (the ledger is honestly empty today).
 *   - SIGNED, PQ-HONEST: signed with Ed25519 (asymmetric, so a verifier needs only the public key, not
 *     trust in Korrith). Post-quantum (ML-DSA) signing is not available in this runtime, so the
 *     attestation is classically signed and carries an honest "PQ signing pending" note; a PQ claim is
 *     never fabricated.
 *   - BOTH PROFILES: a CLIENT attestation states that one organization's validated state. An ESTATE
 *     PORTFOLIO attestation states the book as counts and a distribution across N clients and leaks NO
 *     single client's data (counts and distribution only). The estate can also issue a per-client
 *     attestation on a client's behalf.
 *   - NO SCORE MOVE: read-only of the ledger, custody chain and posture; it changes no score.
 */

export const ATTESTATION_VERSION = "korrith-attestation-1";

// An attestation's honest lifetime: it expires rather than going silently out of date. The expiry is
// SIGNED into the body so a third party can check it offline. Configurable; defaults to 30 days.
const DEFAULT_TTL_DAYS = 30;
export function attestationTtlMs(): number {
  const d = Number(process.env.KORRITH_ATTESTATION_TTL_DAYS);
  return (Number.isFinite(d) && d > 0 ? d : DEFAULT_TTL_DAYS) * 86_400_000;
}

// An honest negation disclaimer (assessment, not a certification or guarantee). Uses only honest
// negations so it never renders an overclaim.
export const ATTESTATION_DISCLAIMER =
  "This is a verifiable posture attestation: a signed statement of Korrith's ledger-backed validated state for this scope, anchored to the forensic custody chain. It is an ASSESSMENT for assurance support, NOT a certification, guarantee or warranty, and makes no claim of being fully secure. It states only what was validated; an untested item is not asserted clean. Every claim traces to a real proof hash and custody entry.";

// PQ honesty: ML-DSA (post-quantum) signing is not available in this runtime, so attestations are
// classically signed (Ed25519) and this note is carried; a PQ claim is never fabricated.
export const PQ_STATUS_NOTE = "post-quantum (ML-DSA) signing pending; this attestation is classically signed with Ed25519 (an honest classical signature, never a fabricated PQ claim)";

function sha256hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
function scopeKeyOf(scope: ActiveScope): string {
  return scope.kind === "client" ? `client:${scope.clientId}` : "estate";
}

// Deterministic canonical serialization (sorted keys, recursive) so the signed body is reproducible by
// a verifier from the shared fields alone. Exported so the independent verifier (1.2) reconstructs the
// exact bytes that were signed.
export function canonicalize(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
  const o = v as Record<string, unknown>;
  return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + canonicalize(o[k])).join(",") + "}";
}

// ---- signing key (Ed25519). The PRIVATE key lives on the Tailscale-only signing host, NEVER in this process.
// This module reads only the PUBLIC record (get-only) and delegates signing to the Signer seam. Provisioning
// (minting or importing a key) is an EXPLICIT one-time operation OUTSIDE the request path
// (scripts/provision-attestation-key.mjs), so an absent/lost record HARD-FAILS here and never silently mints a
// new identity (the silent-substitution bug). retiredAt = null is the single active key (the inert rotation
// seam; rotation machinery is deferred). -------------------------------------------------------------

export type AttestationKeyView = { algorithm: string; postQuantum: boolean; publicKey: string; publicKeyId: string };

// The kid a relying party pins: sha256 of the SPKI PEM. Shared by provisioning and any pin surface.
export function attestationKeyId(publicKeyPem: string): string {
  return sha256hex(publicKeyPem);
}

// GET-ONLY read of the ACTIVE public key record. Throws AttestationKeyAbsentError if there is no active record.
// NEVER creates a key -- provisioning is explicit and out-of-band. This is the sole key read on the sign path.
export async function getActiveAttestationKey(orgId: string): Promise<AttestationKeyView> {
  const rec = await prisma.attestationKey.findFirst({ where: { orgId, retiredAt: null }, select: { algorithm: true, postQuantum: true, publicKey: true, publicKeyId: true } });
  if (!rec) {
    logSignerAbsent(orgId);
    throw new AttestationKeyAbsentError(orgId);
  }
  return rec;
}

// ---- the attestation body ----------------------------------------------------------------------

export type AttestationKind = "client" | "estate-portfolio" | "client-non-exposure" | "estate-non-exposure-portfolio" | "client-remediation" | "estate-remediation-portfolio";
export type AttestationClaim = { findingId: string; title: string; severity: string; phase: string; phaseLabel: string; proven: string; validatedAt: string | null; proofHash: string; custodyRef: string | null };
// Aggregate portfolio counts (no single client's data). totalValidatedExposures / totalProvenClosed are
// the positive book (1.1); testedAbsentTotal / byTestedAbsent are the non-exposure book (1.4). Optional
// so each kind populates only its own counts.
export type PortfolioSummary = { clientCount: number; byBand: Record<string, number>; totalValidatedExposures: number; totalProvenClosed: number; testedAbsentTotal?: number; byTestedAbsent?: Record<string, number> };

export type AttestationBody = {
  version: string;
  kind: AttestationKind;
  scopeLabel: string;
  issuedAt: string;
  expiresAt: string; // the honest expiry, SIGNED so a third party can check it offline
  custodyHead: string;
  custodyChainIntact: boolean;
  disclaimer: string;
  pqStatus: string;
  empty: boolean;
  claims: AttestationClaim[];
  portfolio: PortfolioSummary | null;
};

export type SignedAttestation = {
  id: string;
  kind: AttestationKind;
  scopeLabel: string;
  body: AttestationBody;
  contentHash: string;
  signature: string; // base64
  algorithm: string;
  postQuantum: boolean;
  publicKey: string;
  publicKeyId: string;
  empty: boolean;
};

// Build the CLIENT attestation body: the scope's validated ledger entries, each carrying its proof hash
// and a custody-chain link. Honest-empty when there is no validated state.
async function buildClientBody(orgId: string, scope: ActiveScope, now: Date): Promise<AttestationBody> {
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";
  const ledger = await buildAssuranceLedger(orgId, scope);
  const custody = await exportForensicCustody(orgId, scope, { now });
  const custodyByFinding = new Map(custody.entries.filter((e) => e.source === "validated-evidence").map((e) => [e.backingRef, e.refId]));
  const claims: AttestationClaim[] = ledger.map((l) => ({ findingId: l.findingId, title: l.title, severity: l.severity, phase: l.phase, phaseLabel: l.phaseLabel, proven: l.proven, validatedAt: l.validatedAt ? l.validatedAt.toISOString() : null, proofHash: l.proofHash, custodyRef: custodyByFinding.get(l.findingId) ?? null }));
  return { version: ATTESTATION_VERSION, kind: "client", scopeLabel, issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + attestationTtlMs()).toISOString(), custodyHead: custody.chain.head ?? "", custodyChainIntact: custody.chain.intact, disclaimer: ATTESTATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: claims.length === 0, claims, portfolio: null };
}

// Compute the ESTATE PORTFOLIO summary: counts and a distribution across N clients, with NO single
// client's data. Each client contributes only to aggregate counts (band distribution, validated and
// proven-closed totals); no client id, name, finding or proof appears. Exported so the independent
// verifier (1.2) can re-derive the current counts to detect a stale portfolio attestation.
export async function computeEstatePortfolio(orgId: string, now: Date): Promise<PortfolioSummary> {
  const clients = await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true, name: true } });
  const byBand: Record<string, number> = { green: 0, amber: 0, red: 0, unknown: 0 };
  let totalValidatedExposures = 0;
  let totalProvenClosed = 0;
  for (const c of clients) {
    const clientScope: ActiveScope = { kind: "client", clientId: c.id, clientName: c.name };
    const posture = await currentPostureForScope(orgId, clientScope);
    const band = posture.band ?? "unknown";
    byBand[band] = (byBand[band] ?? 0) + 1;
    const model = await buildAssurance(orgId, clientScope, { now, append: false });
    totalValidatedExposures += model.ledger.length;
    totalProvenClosed += model.closedLoopSummary.proven_closed ?? 0;
  }
  return { clientCount: clients.length, byBand, totalValidatedExposures, totalProvenClosed };
}

// Build the ESTATE PORTFOLIO body from the aggregate summary, anchored to the estate custody head.
async function buildEstateBody(orgId: string, now: Date): Promise<AttestationBody> {
  const portfolio = await computeEstatePortfolio(orgId, now);
  const custody = await exportForensicCustody(orgId, { kind: "estate" }, { now });
  return { version: ATTESTATION_VERSION, kind: "estate-portfolio", scopeLabel: "estate portfolio", issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + attestationTtlMs()).toISOString(), custodyHead: custody.chain.head ?? "", custodyChainIntact: custody.chain.intact, disclaimer: ATTESTATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: portfolio.clientCount === 0 || (portfolio.totalValidatedExposures === 0 && portfolio.totalProvenClosed === 0), claims: [], portfolio };
}

// ---- build + sign + persist --------------------------------------------------------------------

// Build, sign and persist a verifiable posture attestation for a scope. An estate scope produces the
// PORTFOLIO attestation (counts and distribution only); a client scope produces that client's
// attestation. Read-only of the sources; moves no score.
export async function buildAttestation(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<SignedAttestation> {
  const now = opts.now ?? new Date();
  const body = scope.kind === "client" ? await buildClientBody(orgId, scope, now) : await buildEstateBody(orgId, now);
  return signAndPersistAttestation(orgId, scopeKeyOf(scope), body, now);
}

// Sign a built body with the org's Ed25519 key and persist the attestation record. Shared by the
// posture attestation (1.1) and the non-exposure attestation (1.4) so both use the EXACT same signing
// and storage path (and verify identically via 1.2).
export async function signAndPersistAttestation(orgId: string, scopeKey: string, body: AttestationBody, now: Date): Promise<SignedAttestation> {
  const key = await getActiveAttestationKey(orgId); // GET-ONLY: hard-fail if absent; never mints
  const canonical = canonicalize(body);
  const contentHash = sha256hex(canonical);
  const signed = await getSigner().sign(Buffer.from(canonical)); // delegated; hard-fail if the signer is unreachable
  if (signed.publicKeyId !== key.publicKeyId) {
    logSignerKidMismatch(orgId, key.publicKeyId, signed.publicKeyId);
    throw new SignerKeyMismatchError(orgId, key.publicKeyId, signed.publicKeyId);
  }
  const signature = signed.signature;
  const rec = await prisma.attestation.create({
    data: { orgId, kind: body.kind, scopeKey, scopeLabel: body.scopeLabel, issuedAt: new Date(body.issuedAt), expiresAt: new Date(body.expiresAt), contentHash, custodyHead: body.custodyHead, algorithm: key.algorithm, postQuantum: key.postQuantum, signature, publicKey: key.publicKey, publicKeyId: key.publicKeyId, body: body as unknown as object, empty: body.empty, status: "active", freshness: "fresh", freshnessAsOf: now },
  });
  return { id: rec.id, kind: body.kind, scopeLabel: body.scopeLabel, body, contentHash, signature, algorithm: key.algorithm, postQuantum: key.postQuantum, publicKey: key.publicKey, publicKeyId: key.publicKeyId, empty: body.empty };
}

// The estate issues a per-client attestation on a client's behalf: exactly the client's own attestation.
export async function issuePerClientAttestation(orgId: string, clientId: string, opts: { now?: Date } = {}): Promise<SignedAttestation | null> {
  const client = await prisma.client.findFirst({ where: { id: clientId, orgId }, select: { id: true, name: true } });
  if (!client) return null;
  return buildAttestation(orgId, { kind: "client", clientId: client.id, clientName: client.name }, opts);
}

// The public verifying key for an org (what a third party pins). Never exposes the private key.
export async function attestationPublicKey(orgId: string): Promise<AttestationKeyView | null> {
  const k = await prisma.attestationKey.findFirst({ where: { orgId, retiredAt: null }, select: { algorithm: true, postQuantum: true, publicKey: true, publicKeyId: true } });
  return k ? { algorithm: k.algorithm, postQuantum: k.postQuantum, publicKey: k.publicKey, publicKeyId: k.publicKeyId } : null;
}

// ---- Q3b -- OWN-ATTESTATION PQ READINESS (a READ-ONLY descriptor, NOT a swap) -------------------
// Korrith's own attestations are Ed25519 (classical). The PQC signature primitives (ML-DSA / SLH-DSA) are
// GENUINELY ABSENT from the Node runtime and dependencies, so a post-quantum signature CANNOT be produced
// today. This descriptor COMPOSES the existing PQ_STATUS_NOTE + the live key's postQuantum flag and NAMES the
// swap points (keygen / sign / persist) as readiness information. It is READ-ONLY: it reads the public key,
// touches no private key, produces no signature, and NEVER sets postQuantum. The honesty invariant -- a
// relying party trusts these attestations, so a fabricated PQ claim is the worst possible failure -- is
// preserved BY CONSTRUCTION: postQuantum is carried from the live key (always false), never asserted here.
export const PQC_SIGNATURE_TARGETS = ["ML-DSA (FIPS 204)", "SLH-DSA (FIPS 205)"] as const;

export type AttestationSwapPoint = { location: string; symbol: string; change: string };
export type OwnAttestationPqReadiness = {
  available: boolean; // a key exists to describe; honest-unavailable before the first attestation is issued
  currentAlgorithm: string; // the live signing algorithm ("ed25519"); classical
  postQuantum: boolean; // carried from the live key -- MUST stay false; never fabricated here
  state: "classical-pending-pq";
  pqStatus: string; // PQ_STATUS_NOTE, verbatim
  targets: string[]; // the pending PQ signature primitives
  blockedOn: string; // the real blocker: no PQ signing primitive in the runtime/deps
  swapPoints: AttestationSwapPoint[]; // keygen / sign / persist, NAMED as readiness info (never performed here)
};

export async function ownAttestationPqReadiness(orgId: string): Promise<OwnAttestationPqReadiness> {
  const key = await attestationPublicKey(orgId); // READ-ONLY: never creates a key, never signs
  const swapPoints: AttestationSwapPoint[] = [
    { location: "scripts/provision-attestation-key.mjs (provisioning, out-of-band)", symbol: "ed25519 keypair provisioning", change: "provision an ML-DSA / SLH-DSA keypair onto the signing host once a PQ signature primitive is available" },
    { location: "attestation-signer.ts::Signer.sign (via the signing host)", symbol: "getSigner().sign(canonicalBytes)", change: "the signing host produces a real PQ signature with the PQ private key; only then is a post-quantum claim honest" },
    { location: "AttestationKey.postQuantum / Attestation.postQuantum", symbol: "postQuantum Boolean @default(false)", change: "flips to true ONLY when the persisted signature is genuinely post-quantum" },
  ];
  return {
    available: !!key,
    currentAlgorithm: key?.algorithm ?? "none",
    postQuantum: key?.postQuantum ?? false, // read from the live key; MUST be false, never set here
    state: "classical-pending-pq",
    pqStatus: PQ_STATUS_NOTE,
    targets: [...PQC_SIGNATURE_TARGETS],
    blockedOn:
      "no ML-DSA / SLH-DSA signing primitive is available in the Node runtime or dependencies; the PQ swap is blocked on that primitive, so the attestation is honestly classical (Ed25519) and postQuantum stays false",
    swapPoints,
  };
}
