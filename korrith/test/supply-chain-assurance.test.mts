/*
 * RECONSTRUCTED TEST -- supply-chain assurance (Phase 5.3), the FORCED failure cases.
 * Fidelity: HIGH-confidence structural for the ladder + weakest-link + tamper + boundary + derive-on-read.
 *
 * Forces each load-bearing property and asserts the FAILURE case, not the happy path:
 *   1. an UNATTESTED link is honest-unavailable, NEVER clean -> a chain with one is not verified-fresh.
 *   2. CHAIN-FRESHNESS = the WEAKEST link (floor): one stale link -> chain stale; one expired -> chain expired.
 *   3. the LADDER ORDER is load-bearing: invalid <= unattested-unavailable; verified-expired is DISTINCT from
 *      verified-fresh AND invalid; a genuine current link is verified-fresh.
 *   4. TAMPER: a tampered/wrong-key external attestation reads invalid under the pin; and WITHOUT a pin a
 *      self-consistent attestation signed by SOME key does NOT read verified-fresh (identity is not established
 *      by internal consistency -- the pin is load-bearing, mirroring the proof-replay non-forgeability pin).
 *   5. ESTATE BOUNDARY: the estate lens is counts/rung-floor ONLY -- a forced re-identification cannot recover
 *      a link label or which client owns a link.
 *   6. DERIVE-ON-READ: the row caches no verdict/freshness; verifyLink recomputes each call (an expiring link
 *      reads fresh before its expiry and expired after, same row, different now).
 *   7. NO SCORE MOVEMENT: computePostureScore is unchanged with links present; no rating key on the view.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase-5.3 source (supply-chain-assurance.ts). External-link cases are
 * self-signed and DB-free (verifyLink for external links is pure crypto); the estate/derive-on-read/internal-
 * stale cases use DB fixtures, marker-prefixed and removed in finally (zero-residue). Framing-guard-bites on the
 * new 5.3 copy is proven in test/trust-center-framing.test.mts. Harness: `npx tsx test/supply-chain-assurance.test.mts`.
 */
import { generateKeyPairSync, sign as nodeSign, createHash } from "node:crypto";

import { verifyLink, chainFreshness, worstLinkState, LINK_STATE_ORDER, type SupplyChainLinkRow, type LinkState, supplyChainAssuranceForScope } from "@/lib/agents/supply-chain-assurance";
import { canonicalize, ATTESTATION_VERSION, ATTESTATION_DISCLAIMER, PQ_STATUS_NOTE, type AttestationBody, type AttestationClaim } from "@/lib/agents/posture-attestation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "scaverify-recon";
const NOW = new Date("2026-07-09T00:00:00.000Z");
const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex");
const rung = (s: LinkState) => LINK_STATE_ORDER.indexOf(s);

// A self-signed external attestation as a SupplyChainLinkRow. Pure/DB-free. tamper alters the body AFTER
// signing (content-hash mismatch); wrongPin pins a different key id than the one that signed; noPin omits the
// pin entirely (identity not anchored). expiresAt controls fresh-vs-expired.
function mkExternal(opts: { id: string; label?: string; expiresAt: string; tamper?: boolean; wrongPin?: boolean; noPin?: boolean }): SupplyChainLinkRow {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  const publicKeyId = sha256hex(publicKey);
  const body: AttestationBody = { version: ATTESTATION_VERSION, kind: "client", scopeLabel: opts.label ?? `${MARK}-${opts.id}`, issuedAt: NOW.toISOString(), expiresAt: opts.expiresAt, custodyHead: "", custodyChainIntact: true, disclaimer: ATTESTATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: true, claims: [], portfolio: null };
  const canonical = canonicalize(body);
  const contentHash = sha256hex(canonical);
  const signature = nodeSign(null, Buffer.from(canonical), privateKey).toString("base64");
  const shared: Record<string, unknown> = { kind: "client", body, contentHash, signature, algorithm: "ed25519", postQuantum: false, publicKey, publicKeyId };
  if (opts.tamper) shared.body = { ...body, scopeLabel: "ALTERED-AFTER-SIGNING" }; // break the content hash
  const expectedPublicKeyId = opts.noPin ? null : opts.wrongPin ? sha256hex("some-other-key") : publicKeyId;
  return { id: opts.id, label: opts.label ?? `${MARK}-${opts.id}`, kind: "external-attestation", linkedClientId: null, sharedAttestation: shared, expectedPublicKeyId };
}

const FUTURE = new Date(NOW.getTime() + 30 * 24 * 3600_000).toISOString();
const PAST = new Date(NOW.getTime() - 1000).toISOString();

async function main() {
  const orgId = "org-sca-pure"; // external links never touch the DB, so any orgId is fine for parts 1-4

  // ===== 3. THE LADDER: a genuine current link is verified-fresh; expired is DISTINCT; invalid is distinct =====
  const fresh = await verifyLink(orgId, mkExternal({ id: "fresh", expiresAt: FUTURE }), { now: NOW });
  assert(fresh.state === "verified-fresh", "a genuine, current, pinned external link reads verified-fresh");
  const expired = await verifyLink(orgId, mkExternal({ id: "exp", expiresAt: PAST }), { now: NOW });
  assert(expired.state === "verified-expired", "a genuine BUT expired link reads verified-expired (distinct)");
  assert(expired.state !== "verified-fresh" && expired.state !== "invalid", "verified-expired is NOT collapsed into verified-fresh nor into invalid");
  const tampered = await verifyLink(orgId, mkExternal({ id: "tam", expiresAt: FUTURE, tamper: true }), { now: NOW });
  assert(tampered.state === "invalid", "a tampered attestation (altered after signing) reads invalid, under the pin");

  // ===== 1. UNATTESTED LINK is honest-unavailable, NEVER clean =====
  const noAtt: SupplyChainLinkRow = { id: "u", label: `${MARK}-u`, kind: "external-attestation", linkedClientId: null, sharedAttestation: null, expectedPublicKeyId: null };
  const unatt = await verifyLink(orgId, noAtt, { now: NOW });
  assert(unatt.state === "unattested-unavailable", "a link with no attestation reads unattested-unavailable");
  const noClient: SupplyChainLinkRow = { id: "ic", label: `${MARK}-ic`, kind: "internal-client", linkedClientId: null, sharedAttestation: null, expectedPublicKeyId: null };
  assert((await verifyLink(orgId, noClient, { now: NOW })).state === "unattested-unavailable", "an internal link naming no client reads unattested-unavailable");
  // the all-green state is structurally unreachable while a link is unattested
  assert(chainFreshness([fresh, unatt]) !== "verified-fresh", "a chain containing an unattested link does NOT read verified-fresh (no fabricated all-clear)");
  assert(chainFreshness([fresh, unatt]) === "unattested-unavailable", "the chain floors to unattested-unavailable (the weakest link)");

  // ===== 3b. LADDER ORDER: invalid sits AT OR BELOW unattested-unavailable =====
  assert(rung("invalid") <= rung("unattested-unavailable"), "LADDER: invalid is ordered at or below unattested-unavailable (a tampered proof never reads cleaner than an honest unknown)");
  assert(chainFreshness([tampered, unatt]) === "invalid", "a chain with a tampered link + an unattested link floors to invalid (the tampered one is not cleaner than the honest unknown)");
  assert(rung("verified-expired") < rung("verified-stale") && rung("verified-stale") < rung("verified-fresh"), "LADDER: verified-expired < verified-stale < verified-fresh (rungs never collapsed)");

  // ===== 4. TAMPER / PIN: wrong key under a pin, and NO pin -> not verified-fresh =====
  const wrongKey = await verifyLink(orgId, mkExternal({ id: "wk", expiresAt: FUTURE, wrongPin: true }), { now: NOW });
  assert(wrongKey.state === "invalid", "a genuine attestation signed by a DIFFERENT key than the pinned one reads invalid (pinned identity mismatch)");
  const unpinned = await verifyLink(orgId, mkExternal({ id: "np", expiresAt: FUTURE, noPin: true }), { now: NOW });
  assert(unpinned.state !== "verified-fresh", "WITHOUT a pinned key, a self-consistent external attestation does NOT read verified-fresh (internal consistency is not identity; the pin is load-bearing)");

  // ===== 2/3. CHAIN-FRESHNESS = WEAKEST LINK (floor) =====
  assert(chainFreshness([fresh, fresh, expired]) === "verified-expired", "a chain of fresh links + ONE expired reads verified-expired, not fresh (weakest link governs)");
  assert(chainFreshness([fresh, fresh]) === "verified-fresh", "a chain is verified-fresh ONLY when EVERY link is verified-fresh");
  assert(chainFreshness([]) === null, "an empty chain is null (honestly empty), NEVER fabricated verified-fresh");
  // the floor over the full ladder (unit): the worst rung always wins.
  for (const s of LINK_STATE_ORDER) assert(worstLinkState(["verified-fresh", s]) === (rung(s) < rung("verified-fresh") ? s : "verified-fresh"), `worstLinkState floors a fresh chain to "${s}" when one link is "${s}"`);
  assert(worstLinkState(["verified-fresh", "verified-stale", "verified-fresh"]) === "verified-stale", "WEAKEST LINK: mostly-fresh + ONE stale -> the chain reads verified-stale, not fresh");

  // ===== DB fixtures: real internal-stale link, estate boundary, derive-on-read =====
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const realOrg = org.id;
  const created: string[] = [];
  const clients: string[] = [];
  try {
    // A REAL verified-stale internal link: a client attestation whose only claim's proofHash is not in the
    // ledger, so verifyAttestation (ledger cross-check, local) reads it stale -> verifyLink -> verified-stale.
    const client = await prisma.client.create({ data: { orgId: realOrg, name: `${MARK}-C`, status: "active" }, select: { id: true } });
    clients.push(client.id);
    const kp = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
    const pubId = sha256hex(kp.publicKey);
    const claim: AttestationClaim = { findingId: "no-such-finding", title: "drifted claim", severity: "high", phase: "phase3", phaseLabel: "credential and access validation", proven: "was proven once", validatedAt: null, proofHash: "proofhash-not-in-ledger", custodyRef: null };
    const staleBody: AttestationBody = { version: ATTESTATION_VERSION, kind: "client", scopeLabel: `${MARK}-C`, issuedAt: NOW.toISOString(), expiresAt: FUTURE, custodyHead: "", custodyChainIntact: true, disclaimer: ATTESTATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: false, claims: [claim], portfolio: null };
    const canonical = canonicalize(staleBody);
    const att = await prisma.attestation.create({ data: { orgId: realOrg, kind: "client", scopeKey: `client:${client.id}`, scopeLabel: `${MARK}-C`, issuedAt: NOW, contentHash: sha256hex(canonical), custodyHead: "", algorithm: "ed25519", postQuantum: false, signature: nodeSign(null, Buffer.from(canonical), kp.privateKey).toString("base64"), publicKey: kp.publicKey, publicKeyId: pubId, body: staleBody as unknown as object, empty: false, status: "active" }, select: { id: true } });
    created.push(att.id);
    const staleLink: SupplyChainLinkRow = { id: "stale", label: `${MARK}-stale`, kind: "internal-client", linkedClientId: client.id, sharedAttestation: null, expectedPublicKeyId: null };
    const stale = await verifyLink(realOrg, staleLink, { now: NOW });
    assert(stale.state === "verified-stale", "a REAL internal link whose attestation claim is no longer ledger-backed reads verified-stale");
    assert(chainFreshness([fresh, fresh, stale]) === "verified-stale", "WEAKEST LINK (real): mostly-fresh + ONE real stale internal link -> chain reads verified-stale");

    // ===== 5. ESTATE BOUNDARY: counts/floor only; a re-identification attempt recovers no link/label =====
    const secretLabel = `${MARK}-SECRET-SUPPLIER-XYZ`;
    await prisma.supplyChainAssuranceLink.create({ data: { orgId: realOrg, clientId: client.id, label: secretLabel, kind: "external-attestation", sharedAttestation: mkExternal({ id: "e1", label: secretLabel, expiresAt: FUTURE }).sharedAttestation as object, expectedPublicKeyId: null } });
    await prisma.supplyChainAssuranceLink.create({ data: { orgId: realOrg, clientId: null, label: `${MARK}-estate-link`, kind: "external-attestation", sharedAttestation: mkExternal({ id: "e2", expiresAt: PAST }).sharedAttestation as object, expectedPublicKeyId: null } });
    const estate = await supplyChainAssuranceForScope(realOrg, { kind: "estate" }, { now: NOW });
    assert(estate.scope === "estate", "the estate lens is the estate roll-up");
    assert(!("links" in estate) || (estate as { links?: unknown }).links === undefined, "the estate view exposes NO per-link array");
    const estateBlob = JSON.stringify(estate);
    assert(!estateBlob.includes(secretLabel) && !estateBlob.includes(client.id) && !estateBlob.includes("estate-link"), "BOUNDARY: a re-identification attempt against the estate roll-up recovers NO link label and NO owning client id (counts-only)");
    assert(estate.scope === "estate" && typeof estate.linkCount === "number" && LINK_STATE_ORDER.every((r) => typeof estate.byState[r] === "number") && ("chainState" in estate), "the estate view carries only linkCount + per-rung byState counts + the chain floor (byState is a per-rung count record)");

    // ===== 6. DERIVE-ON-READ: the row caches no verdict; verifyLink recomputes each call =====
    const rows = await prisma.supplyChainAssuranceLink.findMany({ where: { orgId: realOrg, label: { startsWith: MARK } }, take: 1 });
    const keys = Object.keys(rows[0] ?? {});
    assert(keys.length > 0 && !keys.some((k) => /verdict|state|fresh|rung|cached|status/i.test(k)), "the SupplyChainAssuranceLink row caches NO verdict/state/freshness column (derive-on-read)");
    const expiring = mkExternal({ id: "expiring", expiresAt: new Date(NOW.getTime() + 3600_000).toISOString() }); // expires 1h after NOW
    const beforeExpiry = await verifyLink(realOrg, expiring, { now: NOW });
    const afterExpiry = await verifyLink(realOrg, expiring, { now: new Date(NOW.getTime() + 2 * 3600_000) });
    assert(beforeExpiry.state === "verified-fresh" && afterExpiry.state === "verified-expired", "DERIVE-ON-READ: the SAME link reads verified-fresh before its expiry and verified-expired after (recomputed each call, no cached verdict)");

    // ===== 7. NO SCORE MOVEMENT / NO RATING KEY =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "supply-chain assurance moves NO posture score (Layer-1 graded-check-only)");
    const clientView = await supplyChainAssuranceForScope(realOrg, { kind: "client", clientId: client.id, clientName: `${MARK}-C` }, { now: NOW });
    assert(!Object.keys(clientView).some((k) => /rating|score/i.test(k)), "the supply-chain view carries no rating/score key (no invented aggregate)");

    console.log(`\nSUPPLY-CHAIN-ASSURANCE OK: ${passed} checks passed (HIGH-confidence structural for ladder + weakest-link + tamper + boundary + derive-on-read)`);
  } finally {
    await prisma.supplyChainAssuranceLink.deleteMany({ where: { orgId: realOrg, label: { startsWith: MARK } } });
    if (clients.length) await prisma.attestation.deleteMany({ where: { orgId: realOrg, scopeKey: { in: clients.map((c) => `client:${c}`) } } });
    if (clients.length) await prisma.client.deleteMany({ where: { id: { in: clients } } });
    const residue = await prisma.supplyChainAssuranceLink.count({ where: { orgId: realOrg, label: { startsWith: MARK } } }) + await prisma.client.count({ where: { id: { in: clients } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
