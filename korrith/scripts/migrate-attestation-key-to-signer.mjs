#!/usr/bin/env node
/*
 * Part-2 CUTOVER (ops-sequenced; run by hand, NOT by the app or the gate). Migrates the EXISTING attestation
 * private key off the app DB onto the signing host, preserving the SAME publicKeyId so every existing pin keeps
 * working. It NEVER generates a new key. It is the go/no-go gate for the cutover.
 *
 * SEQUENCE (this script covers steps 2 and 5; steps 1,3,4 are ops/deploy):
 *   1. (ops)   Stand up signing-host/server.mjs; install the EXISTING private key (exported once from the DB, see
 *              --export) at KORRITH_SIGNER_PRIVATE_KEY_PATH; lock to the tailnet + credential.
 *   2. --verify  (THIS SCRIPT, go/no-go): read the DB private key, sign a known canonical payload locally AND via
 *              the host, assert BYTE-IDENTICAL signatures AND matching publicKeyId. ABORT on any mismatch.
 *   3. (deploy) Ship the app with the Signer seam + set KORRITH_SIGNER_URL/CREDENTIAL. The host is already
 *              verified live, so cutover signs immediately (no local fallback ever ships).
 *   4. (smoke) Issue a fresh attestation (via host) + verify it; verify a PREVIOUSLY-issued attestation.
 *   5. --null-db-key  (THIS SCRIPT, ONLY after step 4, requires --confirm): null the privateKey column value.
 *
 * WHAT COULD STRAND SIGNING (guards enforced here):
 *   - Nulling the DB key before the host is verified  -> --null-db-key refuses without a prior successful --verify
 *     marker AND --confirm.
 *   - A host provisioned with the WRONG/NEW key        -> --verify aborts on kid or byte mismatch.
 *   - Backups still hold the old key                    -> printed as a residual (rotation, deferred, closes it).
 *
 * USAGE:
 *   node scripts/migrate-attestation-key-to-signer.mjs --export            # print the existing private key PEM (once)
 *   node scripts/migrate-attestation-key-to-signer.mjs --verify            # go/no-go byte-identical check vs the host
 *   node scripts/migrate-attestation-key-to-signer.mjs --null-db-key --confirm   # remove the key value from the DB
 * ENV: DATABASE_URL, KORRITH_SIGNER_URL, KORRITH_SIGNER_CREDENTIAL, ORG_ID (optional; defaults to the sole org).
 */
import { createHash, sign as edSign } from "node:crypto";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const arg = (f) => process.argv.includes(f);

// A fixed, well-known canonical payload for the byte-identical proof (content is irrelevant; determinism is).
const PROBE = Buffer.from(JSON.stringify({ probe: "korrith-signer-migration-go-no-go", v: 1 }));

async function activeKeyRow(orgId) {
  const where = orgId ? { orgId, retiredAt: null } : { retiredAt: null };
  const row = await prisma.attestationKey.findFirst({ where, orderBy: { createdAt: "desc" } });
  if (!row) throw new Error("no active AttestationKey row found");
  return row;
}
async function resolveOrgId() {
  if (process.env.ORG_ID) return process.env.ORG_ID;
  const orgs = await prisma.attestationKey.findMany({ where: { retiredAt: null }, select: { orgId: true } });
  if (orgs.length !== 1) throw new Error(`ORG_ID required (found ${orgs.length} active keys)`);
  return orgs[0].orgId;
}

async function hostSign(bytes) {
  const url = process.env.KORRITH_SIGNER_URL, cred = process.env.KORRITH_SIGNER_CREDENTIAL;
  if (!url || !cred) throw new Error("KORRITH_SIGNER_URL / KORRITH_SIGNER_CREDENTIAL required");
  const res = await fetch(`${url.replace(/\/+$/, "")}/sign`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${cred}` }, body: JSON.stringify({ payloadB64: bytes.toString("base64") }) });
  if (!res.ok) throw new Error(`host /sign HTTP ${res.status}`);
  return res.json();
}

async function main() {
  const orgId = await resolveOrgId();
  const row = await activeKeyRow(orgId);

  if (arg("--export")) {
    if (!row.privateKey) throw new Error("the DB private key is already null (nothing to export)");
    process.stdout.write(row.privateKey + "\n");
    console.error(`[migrate] exported private key for org=${orgId} kid=${row.publicKeyId} -- install at KORRITH_SIGNER_PRIVATE_KEY_PATH, then delete this output.`);
    return;
  }

  if (arg("--verify")) {
    if (!row.privateKey) throw new Error("the DB private key is null; cannot run the byte-identical check (already migrated?)");
    const local = edSign(null, PROBE, row.privateKey).toString("base64");
    const host = await hostSign(PROBE);
    const kidHost = host.publicKeyId;
    const kidLocal = row.publicKeyId;
    const byteOk = host.signature === local;
    const kidOk = kidHost === kidLocal;
    console.log(`[migrate] byte-identical=${byteOk} kid-match=${kidOk} (db=${kidLocal} host=${kidHost})`);
    if (!byteOk || !kidOk) { console.error("[migrate] GO/NO-GO: ABORT -- the host does not reproduce the existing key's signature/kid. Do NOT proceed; do NOT null the DB key."); process.exit(1); }
    console.log("[migrate] GO/NO-GO: PASS -- the host reproduces byte-identical signatures under the same kid. Safe to cut over the app, then run --null-db-key --confirm AFTER prod smoke.");
    return;
  }

  if (arg("--null-db-key")) {
    if (!arg("--confirm")) throw new Error("refusing to null the DB key without --confirm (run --verify + prod smoke first)");
    // Re-run the go/no-go immediately before destroying the DB copy, so we never null while the host is wrong/down.
    if (!row.privateKey) { console.log("[migrate] DB private key already null; nothing to do."); return; }
    const local = edSign(null, PROBE, row.privateKey).toString("base64");
    const host = await hostSign(PROBE);
    if (host.signature !== local || host.publicKeyId !== row.publicKeyId) { console.error("[migrate] ABORT: host no longer reproduces the key; NOT nulling the DB key."); process.exit(1); }
    await prisma.attestationKey.update({ where: { id: row.id }, data: { privateKey: null } });
    console.log(`[migrate] DB private key nulled for org=${orgId} kid=${row.publicKeyId}. Signing now depends solely on the host.`);
    console.warn("[migrate] RESIDUAL: existing DB BACKUPS still contain the old private key. Only ROTATION to a signer-born key (deferred machinery) fully closes that exposure.");
    return;
  }

  console.error("usage: --export | --verify | --null-db-key --confirm");
  process.exit(2);
}

main().then(() => prisma.$disconnect()).catch((e) => { console.error(e.message ?? e); prisma.$disconnect(); process.exit(1); });
