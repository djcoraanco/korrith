import { NextResponse } from "next/server";

import { ingestEvidence, type IngestInput } from "@/lib/agents/host-agent";

/*
 * Host-agent evidence ingest endpoint (Phase 0). Authenticated per agent by its scoped
 * credential (header x-agent-credential) and verified per payload by an Ed25519 signature
 * against the agent's registered public key. Anything unsigned, replayed, expired, out of
 * the agent's authorized scope, or violating the PII minimization rules is rejected. The
 * evidence is stored already-minimized; this endpoint only records, never acts.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ ok: false, reason: "invalid JSON body" }, { status: 400 });
  }
  const b = (body ?? {}) as Record<string, unknown>;
  const credential = request.headers.get("x-agent-credential") ?? str(b.credential);

  const input: IngestInput = {
    agentId: str(b.agentId),
    credential,
    capability: str(b.capability),
    clientId: typeof b.clientId === "string" ? b.clientId : null,
    host: str(b.host),
    nonce: str(b.nonce),
    issuedAt: str(b.issuedAt),
    payload: b.payload,
    signature: str(b.signature),
  };

  const result = await ingestEvidence(input);
  if (result.ok) return NextResponse.json(result, { status: 200 });
  // An authentication / authorization / signature failure is a 401; a malformed or
  // replayed/expired payload is a 400. Never a 200 for a rejected post.
  const authFail = /credential|not active|revoked|signature|unsigned|authorized scope|agent binding|agent not found/i.test(result.reason);
  return NextResponse.json(result, { status: authFail ? 401 : 400 });
}
