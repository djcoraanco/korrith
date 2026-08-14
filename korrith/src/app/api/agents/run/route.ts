import { NextResponse } from "next/server";
import { z } from "zod";

import { getTenant, isClientPrincipal } from "@/lib/tenant";
import { runAgentForOrg, runAgentForAllOrgs } from "@/lib/agents/registry";
import { AgentNotFoundError } from "@/lib/agents/types";

/*
 * Authenticated endpoint that runs an agent. Called by the Redis-backed worker
 * (scripts/worker.mjs) with the service bearer token, or by a logged in operator
 * for their own org. The agent logic runs here, inside the app, where it has the
 * full server runtime; the worker only schedules.
 *
 * A session run is manual (run-now from the agents console) and ignores the
 * enabled flag. A service run is scheduled and skips agents disabled for the org.
 */

const bodySchema = z.object({ agent: z.string().min(1), orgId: z.string().optional() }).strict();

export async function POST(request: Request) {
  let json: unknown;
  try {
    json = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  const parsed = bodySchema.safeParse(json);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid payload" }, { status: 400 });
  }
  const { agent, orgId } = parsed.data;

  // Session caller: run for their own org, manually.
  const tenant = await getTenant();
  if (tenant) {
    // S3d: a client cannot run an org agent; the operator session + the service-token path below are unaffected.
    if (isClientPrincipal(tenant)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
    try {
      const result = await runAgentForOrg(agent, tenant.orgId, { manual: true });
      return NextResponse.json({ ok: true, result });
    } catch (e) {
      if (e instanceof AgentNotFoundError) {
        return NextResponse.json({ error: e.message }, { status: 404 });
      }
      const message = e instanceof Error ? e.message : "agent run failed";
      return NextResponse.json({ error: message }, { status: 500 });
    }
  }

  const token = process.env.SERVICE_API_TOKEN;
  const header = request.headers.get("authorization") ?? "";
  const presented = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token || presented !== token) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    if (orgId) {
      const result = await runAgentForOrg(agent, orgId);
      return NextResponse.json({ ok: true, result });
    }
    const results = await runAgentForAllOrgs(agent);
    return NextResponse.json({ ok: true, results });
  } catch (e) {
    if (e instanceof AgentNotFoundError) {
      return NextResponse.json({ error: e.message }, { status: 404 });
    }
    const message = e instanceof Error ? e.message : "agent run failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
