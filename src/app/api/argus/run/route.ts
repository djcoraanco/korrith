import { NextResponse } from "next/server";
import { z } from "zod";

import { authorizeServiceRequest } from "@/lib/service-auth";
import { getTenant } from "@/lib/tenant";
import { runArgusInsights } from "@/lib/argus";

// Server route that triggers an Argus insight run. Reachable by a logged in
// operator (from the Argus console) or by n8n and agents with the service
// token. Long running work stays server side, never in the browser.
const bodySchema = z.object({ orgId: z.string().optional() }).default({});

export async function POST(request: Request) {
  let json: unknown = {};
  try {
    json = await request.json();
  } catch {
    // Empty body is fine for a session caller.
  }

  const parsed = bodySchema.safeParse(json ?? {});
  const bodyOrgId = parsed.success ? parsed.data.orgId : undefined;

  const auth = await authorizeServiceRequest(request, bodyOrgId);
  if (!auth) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  // Honest trigger record: a session operator triggered it (named by their
  // session), or a service-token caller did (the system, with no session).
  const tenant = auth.authorType === "user" ? await getTenant() : null;
  const trigger =
    auth.authorType === "user"
      ? {
          authorId: auth.authorId,
          triggeredByType: "user" as const,
          triggeredByLabel: tenant?.name?.trim() || tenant?.email || "Operator",
        }
      : {
          authorId: null,
          triggeredByType: "system" as const,
          triggeredByLabel: "System (service token)",
        };

  try {
    const insights = await runArgusInsights(auth.orgId, trigger);
    return NextResponse.json({ created: insights.length, insights });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Argus run failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
