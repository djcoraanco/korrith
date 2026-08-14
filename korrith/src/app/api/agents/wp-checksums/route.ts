import { NextResponse } from "next/server";

import { authenticateAgent } from "@/lib/agents/host-agent";
import { wordpressCoreChecksums } from "@/lib/agents/wp-checksums";

/*
 * Host-compromise S1 -- the WordPress core-checksum proxy. Agent-credential-gated (the SAME auth as
 * /api/agents/evidence: agentId + x-agent-credential). The agent asks Korrith for the authoritative core
 * checksums so it stays single-destination; Korrith fetches + caches from api.wordpress.org. A WP.org failure
 * or unknown version returns a non-200 the agent routes to UNAVAILABLE -- never an empty checksum map as 200
 * (which would let the agent falsely report a clean file-integrity read). Read-only; caches nothing per-tenant.
 */
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const url = new URL(request.url);
  const agentId = request.headers.get("x-agent-id") ?? url.searchParams.get("agentId") ?? "";
  const credential = request.headers.get("x-agent-credential") ?? "";

  const auth = await authenticateAgent(agentId, credential);
  if (!auth.ok) return NextResponse.json({ ok: false, reason: auth.reason }, { status: 401 });

  const version = url.searchParams.get("version") ?? "";
  const locale = url.searchParams.get("locale") || "en_US";

  const res = await wordpressCoreChecksums(version, locale);
  if (!res.ok) {
    // Upstream/unknown-version failures are 502 (a real error the agent maps to unavailable), an invalid
    // version/locale param is a 400. Never a 200 with an empty/absent checksum set.
    const badParam = /invalid version|invalid locale/i.test(res.reason);
    return NextResponse.json({ ok: false, reason: res.reason }, { status: badParam ? 400 : 502 });
  }
  return NextResponse.json({ ok: true, version, locale, checksums: res.checksums }, { status: 200 });
}
