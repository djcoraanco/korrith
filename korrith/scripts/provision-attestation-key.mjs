#!/usr/bin/env node
/*
 * Provision an attestation signing key for an org (EXPLICIT, one-time, OUTSIDE the request path). This is the
 * "create" half that was split out of the old get-or-create, so the signing path can be GET-ONLY and hard-fail
 * on an absent key instead of silently minting a new identity.
 *
 * It generates an Ed25519 keypair, writes the ACTIVE public record to the DB with privateKey = NULL (the private
 * key never lands in the DB), and prints the private key PEM ONCE for installation onto the signing host at
 * KORRITH_SIGNER_PRIVATE_KEY_PATH. Use this for a NEW org. To MIGRATE an existing DB key (preserving its kid),
 * use migrate-attestation-key-to-signer.mjs instead -- do NOT generate a new key for an org that already has one.
 *
 * USAGE: ORG_ID=<org> node scripts/provision-attestation-key.mjs
 * ENV:   DATABASE_URL, ORG_ID
 */
import { generateKeyPairSync, createHash } from "node:crypto";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

async function main() {
  const orgId = process.env.ORG_ID;
  if (!orgId) throw new Error("ORG_ID is required");
  const existing = await prisma.attestationKey.findFirst({ where: { orgId, retiredAt: null } });
  if (existing) throw new Error(`org ${orgId} already has an active key (kid ${existing.publicKeyId}); use migrate-attestation-key-to-signer.mjs, never provision a second identity`);

  const { publicKey, privateKey } = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  const publicKeyId = createHash("sha256").update(publicKey).digest("hex");
  await prisma.attestationKey.create({ data: { orgId, algorithm: "ed25519", postQuantum: false, publicKey, privateKey: null, publicKeyId, retiredAt: null } });

  console.error(`[provision] wrote active public record for org=${orgId} kid=${publicKeyId} (privateKey stored as NULL)`);
  console.error("[provision] install the private key below onto the signing host at KORRITH_SIGNER_PRIVATE_KEY_PATH, then delete this output:");
  process.stdout.write(privateKey + "\n");
}

main().then(() => prisma.$disconnect()).catch((e) => { console.error(e.message ?? e); prisma.$disconnect(); process.exit(1); });
