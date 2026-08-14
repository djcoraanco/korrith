/*
 * Test-only signer fixture (NOT a *.test.mts, so the gate never runs it as a suite). Provisions a test
 * AttestationKey PUBLIC record with the private key stored as NULL (proving the sign path never reads it) and
 * installs an in-process FakeSigner holding the matching private key in memory. This is the dev/test injection
 * the Signer seam is designed for; no src/ module imports it.
 */
import { generateKeyPairSync, sign as nodeSign, createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { setSignerForTests, type Signer, type SignResult } from "@/lib/agents/attestation-signer";

export class FakeSigner implements Signer {
  constructor(
    public readonly privateKey: string,
    public readonly publicKey: string,
    public readonly publicKeyId: string,
    public readonly algorithm = "ed25519",
    public readonly postQuantum = false,
  ) {}

  async sign(canonicalBytes: Buffer): Promise<SignResult> {
    // Ed25519 is deterministic (RFC 8032): same key + same bytes -> byte-identical signature. This is exactly
    // what the real signing host does, and what the Part-2 go/no-go byte-compare relies on.
    const signature = nodeSign(null, canonicalBytes, this.privateKey).toString("base64");
    return { signature, publicKey: this.publicKey, publicKeyId: this.publicKeyId, algorithm: this.algorithm, postQuantum: this.postQuantum };
  }
}

function kid(publicKeyPem: string): string {
  return createHash("sha256").update(publicKeyPem).digest("hex");
}

// Generate a fresh keypair, write the ACTIVE public record (privateKey NULL), install a FakeSigner bound to the
// matching private key. Returns the FakeSigner so a test can assert its kid.
export async function provisionTestSigner(orgId: string): Promise<FakeSigner> {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  const publicKeyId = kid(publicKey);
  await prisma.attestationKey.deleteMany({ where: { orgId } });
  await prisma.attestationKey.create({ data: { orgId, algorithm: "ed25519", postQuantum: false, publicKey, privateKey: null, publicKeyId, retiredAt: null } });
  const fake = new FakeSigner(privateKey, publicKey, publicKeyId);
  setSignerForTests(fake);
  return fake;
}

// Provision an ACTIVE public record from an EXISTING keypair (migration test: preserve a known kid) and install
// the matching FakeSigner.
export async function provisionTestSignerWithKey(orgId: string, publicKey: string, privateKey: string): Promise<FakeSigner> {
  const publicKeyId = kid(publicKey);
  await prisma.attestationKey.deleteMany({ where: { orgId } });
  await prisma.attestationKey.create({ data: { orgId, algorithm: "ed25519", postQuantum: false, publicKey, privateKey: null, publicKeyId, retiredAt: null } });
  const fake = new FakeSigner(privateKey, publicKey, publicKeyId);
  setSignerForTests(fake);
  return fake;
}
