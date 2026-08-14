#!/usr/bin/env node
import path from "node:path";

// Usage: npx ts-node scripts/e2e_enroll_ingest.ts <baseUrl> <enrollmentToken>
// Example: npx ts-node scripts/e2e_enroll_ingest.ts http://localhost:3000 my-enroll-token

async function main() {
  try {
    const base =
      process.argv[2] || process.env.BASE_URL || "http://localhost:3000";
    const token = process.argv[3] || process.env.ENROLL_TOKEN;
    if (!token) {
      console.error(
        "Usage: ts-node scripts/e2e_enroll_ingest.ts <baseUrl> <enrollmentToken> (or set ENROLL_TOKEN)",
      );
      process.exit(2);
    }
    const enrollUrl = new URL("/api/agents/enroll", base).toString();
    console.log("POST", enrollUrl, "with token (in body)");
    const res = await fetch(enrollUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    const data = await res.json().catch(() => ({}));
    console.log("Enroll response:", res.status, data);

    if (!res.ok) {
      console.error("Enroll failed; cannot proceed to ingest.");
      process.exit(1);
    }

    // The server returns a credential only when enroll succeeds; we cannot sign evidence here without a private key.
    // Print instructions for the operator to sign using an agent key, or attempt an unsigned ingest to see rejection.
    console.log(
      "If enroll returned credential, use your agent to sign an evidence payload and POST to /api/agents/evidence",
    );
    const evidenceUrl = new URL("/api/agents/evidence", base).toString();
    console.log("(Optional) Attempt unsigned ingest to observe rejection:");
    const example = {
      capability: "cms-inventory",
      clientId: null,
      host: "example.local",
      nonce: "test-nonce-123",
      issuedAt: new Date().toISOString(),
      payload: { discovered: true },
    };
    const r2 = await fetch(evidenceUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-agent-credential": "fake",
      },
      body: JSON.stringify(example),
    });
    console.log(
      "Unsigned ingest response:",
      r2.status,
      await r2.text().catch(() => ""),
    );
    process.exit(0);
  } catch (e) {
    console.error("Error in e2e enroll+ingest script:", e);
    process.exit(3);
  }
}

void main();
