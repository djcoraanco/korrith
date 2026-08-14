import { NextResponse } from "next/server";

import { scheduledAgents } from "@/lib/agents/control";

/*
 * Service endpoint the worker polls to learn which agents to schedule and at
 * what cadence: every built-in plus each custom agent enabled on the spine. The
 * worker presents the service bearer token. This keeps scheduling dynamic, so a
 * custom agent built in the console is picked up without redeploying the worker.
 */
export async function GET(request: Request) {
  const token = process.env.SERVICE_API_TOKEN;
  const header = request.headers.get("authorization") ?? "";
  const presented = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token || presented !== token) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const agents = await scheduledAgents();
    return NextResponse.json({ agents });
  } catch (e) {
    const message = e instanceof Error ? e.message : "failed to list scheduled agents";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
