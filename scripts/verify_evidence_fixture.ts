#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";

// Usage: npx ts-node scripts/verify_evidence_fixture.ts <fixture.json>
// fixture.json example: { "core": { ... }, "signatureB64": "...", "publicKeyPem": "-----BEGIN PUBLIC KEY-----..." }

async function main() {
  try {
    const fp = process.argv[2] || process.env.FIXTURE;
    if (!fp) {
      console.error(
        "Usage: ts-node scripts/verify_evidence_fixture.ts <fixture.json>",
      );
      process.exit(2);
    }
    const body = await fs.readFile(path.resolve(fp), "utf8");
    const j = JSON.parse(body);
    const modPath = path.join(
      process.cwd(),
      "korrith",
      "src",
      "lib",
      "agents",
      "host-agent",
    );
    const hostAgent = await import(modPath);
    const core = j.core;
    const signatureB64 = j.signatureB64;
    const publicKeyPem = j.publicKeyPem;
    console.log(
      "evidenceMessage (canonical bytes):\n",
      hostAgent.evidenceMessage(core),
    );
    const ok = hostAgent.verifyEvidenceSignature(
      publicKeyPem,
      core,
      signatureB64,
    );
    console.log("Signature verifies:", ok);
    process.exit(ok ? 0 : 1);
  } catch (e) {
    console.error("Error verifying fixture:", e);
    process.exit(3);
  }
}

void main();
