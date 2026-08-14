import { NextResponse } from "next/server";

import { enrollAgent } from "@/lib/agents/host-agent";

/*
 * Host-agent enrollment endpoint (Phase 0). Authenticated by a one-time, short-lived
 * enrollment token (no logged-in session, no shared secret across agents). It registers
 * the agent's public key, binds it to the token's client + capability scope, and issues
 * a per-agent scoped credential, returned ONCE. A used or expired token is rejected.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ ok: false, reason: "invalid JSON body" }, { status: 400 });
  }
  const b = (body ?? {}) as Record<string, unknown>;
  const token = typeof b.token === "string" ? b.token : "";
  const publicKey = typeof b.publicKey === "string" ? b.publicKey : "";

  const result = await enrollAgent({ token, publicKey });
  // A rejected enrollment (unknown, used, or expired token; bad key) is a 401, never a
  // 200: an agent is never told it enrolled when it did not.
  return NextResponse.json(result, { status: result.ok ? 200 : 401 });
}
