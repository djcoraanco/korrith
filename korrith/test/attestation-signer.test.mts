/*
 * Attestation SIGNER seam (V1) -- forced to bite. Proves the signing key moved off the app DB to the Signer
 * seam WITHOUT weakening any verification, and that the silent-substitution bug is dead:
 *   - both sign sites (signAndPersistAttestation AND replayProof) sign THROUGH the Signer, with privateKey NULL
 *     in the DB record (so nothing reads a DB private key);
 *   - ABSENT active key -> hard fail (AttestationKeyAbsentError), NO key minted (row count unchanged at 0);
 *   - UNREACHABLE signer -> hard fail (SignerUnreachableError), NO key minted, NO local fallback, NO attestation;
 *   - KID DRIFT (signer signs under a different kid) -> hard fail (SignerKeyMismatchError), NO attestation;
 *   - MIGRATION: the seam is byte-identical to a direct local sign with the same key, the kid is preserved, and a
 *     previously-issued attestation still verifies;
 *   - verification paths unchanged (verifyAttestation on a seam-signed attestation is genuine);
 *   - the rotation seam is INERT (a retired second key is representable and ignored; one active key; same behavior);
 *   - a grep-lock: no keygen / no getOrCreateAttestationKey / no direct private-key sign left in src, both sites
 *     route through getSigner(), and no src module imports the test fake.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (DB-backed, no signer host): `npx tsx test/attestation-signer.test.mts` with .env.test loaded.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { generateKeyPairSync, sign as nodeSign, createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import {
  buildAttestation,
  signAndPersistAttestation,
  getActiveAttestationKey,
  attestationPublicKey,
  canonicalize,
  ATTESTATION_VERSION,
  ATTESTATION_DISCLAIMER,
  PQ_STATUS_NOTE,
  type AttestationBody,
} from "@/lib/agents/posture-attestation";
import { toSharedAttestation, verifyAttestation } from "@/lib/agents/attestation-verifier";
import { replayProof } from "@/lib/agents/proof-replay";
import { buildForensicCustody } from "@/lib/agents/forensic-custody";
import {
  RemoteSigner,
  setSignerForTests,
  resetSignerForTests,
  AttestationKeyAbsentError,
  SignerUnreachableError,
  SignerKeyMismatchError,
} from "@/lib/agents/attestation-signer";
import { provisionTestSigner, provisionTestSignerWithKey, FakeSigner } from "./_signer-fixture.mts";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
async function throws(fn: () => Promise<unknown>, ctor: new (...a: never[]) => Error, m: string) {
  try { await fn(); fail(`${m} (expected ${ctor.name}, nothing thrown)`); }
  catch (e) { assert(e instanceof ctor, `${m} (${(e as Error).name})`); }
}

const MARK = "attn-signer-test";
const NOW = new Date("2026-02-01T00:00:00.000Z");

async function cleanup(orgId: string) {
  const clients = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = clients.map((c) => c.id);
  const scopeKeys = ids.map((id) => `client:${id}`);
  await prisma.attestationVerification.deleteMany({ where: { orgId } }).catch(() => {});
  await prisma.attestation.deleteMany({ where: { orgId, scopeKey: { in: scopeKeys } } }).catch(() => {});
  await prisma.forensicCustodyEvent.deleteMany({ where: { orgId, scopeKey: { in: scopeKeys } } }).catch(() => {});
  await prisma.insight.deleteMany({ where: { orgId, title: { startsWith: MARK } } }).catch(() => {});
  await prisma.client.deleteMany({ where: { orgId, name: { startsWith: MARK } } }).catch(() => {});
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  // Snapshot + remove any pre-existing key so the ABSENT test is real; restore-free (tests provision their own).
  await prisma.attestationKey.deleteMany({ where: { orgId } });
  await cleanup(orgId);

  const activeCount = async () => prisma.attestationKey.count({ where: { orgId } });
  const attCount = async (scopeKey: string) => prisma.attestation.count({ where: { orgId, scopeKey } });

  // ---- ABSENT key -> hard fail, NO key minted -----------------------------------------------------------
  {
    assert((await activeCount()) === 0, "precondition: no attestation key row for the org");
    setSignerForTests(new FakeSigner("x", "x", "x")); // even with a signer installed, an absent record must bite FIRST
    await throws(() => buildAttestation(orgId, { kind: "estate" }, { now: NOW }), AttestationKeyAbsentError, "ABSENT key -> AttestationKeyAbsentError");
    assert((await activeCount()) === 0, "ABSENT key -> NO key minted (row count still 0)");
    resetSignerForTests();
  }

  // ---- both sign sites succeed THROUGH the Signer, with privateKey NULL in the DB ------------------------
  const fake = await provisionTestSigner(orgId);
  assert((await prisma.attestationKey.findFirst({ where: { orgId }, select: { privateKey: true } }))?.privateKey === null, "provisioned record stores privateKey = NULL (nothing reads a DB private key)");

  const client = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
  const scope = { kind: "client" as const, clientId: client.id, clientName: client.name };
  for (let n = 1; n <= 2; n++) {
    await prisma.insight.create({ data: { orgId, title: `${MARK} exposure ${n}`, severity: "high", sourceAgent: "credential-validation", entityType: "client", entityId: client.id, status: "open", validationStatus: "confirmed_live", validatedAt: new Date(NOW.getTime() + n * 1000), validationEvidence: { probeType: "credential-validation", method: "http-basic-auth", observation: "accepted", target: `${MARK}.example`, confirmedAt: NOW.toISOString() } } });
  }
  await buildForensicCustody(orgId, scope, { now: NOW, append: true });

  // site 1: signAndPersistAttestation (via buildAttestation)
  const att = await buildAttestation(orgId, scope, { now: NOW });
  assert(att.publicKeyId === fake.publicKeyId, "SITE 1 (attestation) signed through the Signer -> embeds the Signer's kid");
  const v1 = await verifyAttestation(toSharedAttestation(att), { ledger: false, now: NOW });
  assert(v1.genuine && v1.signatureValid, "SITE 1: the seam-signed attestation verifies genuine (verification unchanged)");

  // site 2: replayProof (re-signs a historical proof live)
  const firstSeq = (await prisma.forensicCustodyEvent.findFirst({ where: { orgId, scopeKey: `client:${client.id}` }, orderBy: { seq: "asc" }, select: { seq: true } }))?.seq;
  assert(typeof firstSeq === "number", "a custody event exists to replay");
  const replay = await replayProof(orgId, scope, firstSeq as number, { now: NOW });
  assert(replay.artifact?.publicKeyId === fake.publicKeyId, "SITE 2 (proof replay) signed through the Signer -> embeds the Signer's kid");
  assert(replay.verdict === "valid" && replay.signatureOk === true, "SITE 2: the replay artifact verifies valid (verification unchanged)");

  // ---- REPLAY DEGRADE PRECEDENCE: a detected tamper WINS over an unavailable signer (never masked) --------
  {
    const seq = firstSeq as number;
    const csk = `client:${client.id}`;
    const orig = await prisma.forensicCustodyEvent.findFirst({ where: { orgId, scopeKey: csk, seq }, select: { contentHash: true, chainHash: true } });
    const deadSigner = new RemoteSigner("http://127.0.0.1:1", "x", 300); // signer down (connection refused)

    // CLEAN proof + signer unavailable -> unable-to-verify (deterministic checks pass, only the signature is missing).
    setSignerForTests(deadSigner);
    const cleanDown = await replayProof(orgId, scope, seq, { now: NOW });
    assert(cleanDown.verdict === "unable-to-verify" && cleanDown.artifact === null, "CLEAN proof + signer unavailable -> unable-to-verify (no fabricated valid, no artifact)");

    // TAMPERED contentHash + signer unavailable -> INVALID (the tamper is the finding, not the outage).
    await prisma.forensicCustodyEvent.updateMany({ where: { orgId, scopeKey: csk, seq }, data: { contentHash: "deadbeef".repeat(8) } });
    const tamperedContent = await replayProof(orgId, scope, seq, { now: NOW });
    assert(tamperedContent.verdict === "invalid" && tamperedContent.contentHashOk === false, "TAMPERED contentHash + signer DOWN -> invalid, NOT unable-to-verify (the bug this catches: a tamper must not be masked by the outage)");
    await prisma.forensicCustodyEvent.updateMany({ where: { orgId, scopeKey: csk, seq }, data: { contentHash: orig!.contentHash } });

    // BROKEN chain link + signer unavailable -> INVALID (contentHash intact, chain link broken).
    await prisma.forensicCustodyEvent.updateMany({ where: { orgId, scopeKey: csk, seq }, data: { chainHash: "0".repeat(64) } });
    const brokenChain = await replayProof(orgId, scope, seq, { now: NOW });
    assert(brokenChain.verdict === "invalid" && brokenChain.chainLinkOk === false, "BROKEN chain link + signer DOWN -> invalid, NOT unable-to-verify");
    await prisma.forensicCustodyEvent.updateMany({ where: { orgId, scopeKey: csk, seq }, data: { chainHash: orig!.chainHash } });

    // restore the working signer; CLEAN proof + working signer -> valid (precedence unchanged at the happy path).
    setSignerForTests(fake);
    const cleanUp = await replayProof(orgId, scope, seq, { now: NOW });
    assert(cleanUp.verdict === "valid" && cleanUp.signatureOk === true, "CLEAN proof + working signer -> valid");
  }

  // ---- UNREACHABLE signer -> hard fail, NO key minted, NO attestation, NO local fallback -----------------
  {
    const before = await activeCount();
    const attBefore = await attCount(`client:${client.id}`);
    setSignerForTests(new RemoteSigner("http://127.0.0.1:1", "cred", 500)); // port 1 -> connection refused
    await throws(() => buildAttestation(orgId, scope, { now: NOW }), SignerUnreachableError, "UNREACHABLE signer -> SignerUnreachableError");
    assert((await activeCount()) === before, "UNREACHABLE signer -> NO key minted");
    assert((await attCount(`client:${client.id}`)) === attBefore, "UNREACHABLE signer -> NO attestation persisted (no local fallback)");
    setSignerForTests(fake); // restore the working fake
  }

  // ---- KID DRIFT: signer signs under a different kid -> hard fail, NO attestation ------------------------
  {
    const attBefore = await attCount(`client:${client.id}`);
    const other = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
    const otherKid = createHash("sha256").update(other.publicKey).digest("hex");
    setSignerForTests(new FakeSigner(other.privateKey, other.publicKey, otherKid)); // signs under a kid != the DB active record
    await throws(() => buildAttestation(orgId, scope, { now: NOW }), SignerKeyMismatchError, "KID DRIFT -> SignerKeyMismatchError");
    assert((await attCount(`client:${client.id}`)) === attBefore, "KID DRIFT -> NO attestation persisted");
    setSignerForTests(fake);
  }

  // ---- MIGRATION: byte-identical to a direct local sign; kid preserved; prior attestation still verifies --
  {
    // A known keypair stands in for the EXISTING DB key. Provision the public record (privateKey NULL) + the
    // matching FakeSigner -- i.e. the key material "moved to the host" but the SAME kid is preserved.
    const known = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
    const knownKid = createHash("sha256").update(known.publicKey).digest("hex");
    await provisionTestSignerWithKey(orgId, known.publicKey, known.privateKey);

    const body: AttestationBody = {
      version: ATTESTATION_VERSION, kind: "estate-portfolio", scopeLabel: "estate portfolio",
      issuedAt: NOW.toISOString(), expiresAt: new Date(NOW.getTime() + 30 * 86_400_000).toISOString(),
      custodyHead: "", custodyChainIntact: true, disclaimer: ATTESTATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE,
      empty: true, claims: [], portfolio: { clientCount: 0, byBand: {}, totalValidatedExposures: 0, totalProvenClosed: 0 },
    };
    const expected = nodeSign(null, Buffer.from(canonicalize(body)), known.privateKey).toString("base64");
    const signed = await signAndPersistAttestation(orgId, "estate", body, NOW);
    assert(signed.signature === expected, "MIGRATION: the Signer path is BYTE-IDENTICAL to a direct local sign with the same key (the go/no-go the cutover runs)");
    assert(signed.publicKeyId === knownKid, "MIGRATION: the existing kid is preserved (same publicKeyId)");

    // A previously-issued attestation (att1, under the earlier fake key) still verifies after re-provisioning.
    const v = await verifyAttestation(toSharedAttestation(att), { ledger: false, now: NOW });
    assert(v.genuine, "MIGRATION: a previously-issued attestation still verifies (its embedded key is self-contained)");
    // restore the primary fake for any later work
    setSignerForTests(fake);
    await provisionTestSignerWithKey(orgId, fake.publicKey, fake.privateKey);
  }

  // ---- ROTATION SEAM is INERT: a retired second key is representable and ignored; one active key ----------
  {
    const retired = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
    const retiredKid = createHash("sha256").update(retired.publicKey).digest("hex");
    // A SECOND row for the same org (would have violated the old @unique) with retiredAt set.
    await prisma.attestationKey.create({ data: { orgId, algorithm: "ed25519", postQuantum: false, publicKey: retired.publicKey, privateKey: null, publicKeyId: retiredKid, retiredAt: NOW } });
    assert((await prisma.attestationKey.count({ where: { orgId } })) >= 2, "rotation seam: multiple keys per org are representable (no unique violation)");
    assert((await prisma.attestationKey.count({ where: { orgId, retiredAt: null } })) === 1, "rotation seam: exactly ONE active key");
    const activeView = await getActiveAttestationKey(orgId);
    assert(activeView.publicKeyId !== retiredKid, "rotation seam: getActiveAttestationKey IGNORES the retired key (returns the active one)");
    assert((await attestationPublicKey(orgId))?.publicKeyId === activeView.publicKeyId, "rotation seam: the pin surface returns the same single active key (behavior identical)");
    await prisma.attestationKey.deleteMany({ where: { orgId, retiredAt: NOW } });
  }

  // ---- GREP-LOCK: the private key is gone from src; both sites route through getSigner(); fake not imported --
  {
    const srcFiles: string[] = [];
    const walk = (dir: string) => { for (const e of readdirSync(dir)) { const p = join(dir, e); if (statSync(p).isDirectory()) walk(p); else if (p.endsWith(".ts") || p.endsWith(".tsx")) srcFiles.push(p); } };
    walk("src");
    const read = (p: string) => readFileSync(p, "utf8");
    const anySrc = (needle: string) => srcFiles.filter((f) => read(f).includes(needle));

    assert(anySrc("generateKeyPairSync").length === 0, "grep-lock: NO generateKeyPairSync anywhere in src (keygen is provisioning-only, out-of-band)");
    assert(anySrc("getOrCreateAttestationKey").length === 0, "grep-lock: the mint gateway getOrCreateAttestationKey is GONE from src");
    assert(anySrc("cryptoSign(").length === 0, "grep-lock: NO direct private-key signing (cryptoSign) left in src");
    const posture = read("src/lib/agents/posture-attestation.ts");
    const replaySrc = read("src/lib/agents/proof-replay.ts");
    assert(posture.includes("getSigner()") && replaySrc.includes("getSigner()"), "grep-lock: BOTH sign sites route through getSigner()");
    assert(anySrc("_signer-fixture").length === 0 && anySrc("FakeSigner").length === 0, "grep-lock: no src module imports the test fake (no local signer in the production graph)");
  }

  await cleanup(orgId);
  await prisma.attestationKey.deleteMany({ where: { orgId } });
  console.log(`\nattestation-signer: ${passed} assertions passed`);
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
