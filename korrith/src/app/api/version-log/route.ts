import { NextResponse } from "next/server";
import { z } from "zod";

import { authorizeServiceRequest } from "@/lib/service-auth";
import {
  listVersionLogEntries,
  versionLogInputSchema,
  writeVersionLogEntry,
} from "@/lib/version-log";

// Authenticated API so n8n workflows and agents can post Version Log entries.
// Accepts either a logged in operator session or the shared service bearer
// token. Service callers must name the target org in the body.
//
// The orgId is always taken from the authorized caller, never trusted from the
// body, so a caller cannot write into another tenant's log.

const postBodySchema = versionLogInputSchema
  .omit({ orgId: true, authorType: true, authorId: true })
  .extend({
    // Service callers pass orgId so the request can be scoped; ignored for
    // session callers whose org comes from the session.
    orgId: z.string().optional(),
  });

export async function POST(request: Request) {
  let json: unknown;
  try {
    json = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const parsed = postBodySchema.safeParse(json);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid payload", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const auth = await authorizeServiceRequest(request, parsed.data.orgId);
  if (!auth) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { orgId: _ignored, ...rest } = parsed.data;
  const entry = await writeVersionLogEntry({
    ...rest,
    orgId: auth.orgId,
    authorType: auth.authorType,
    authorId: auth.authorId,
  });

  return NextResponse.json({ entry }, { status: 201 });
}

export async function GET(request: Request) {
  const auth = await authorizeServiceRequest(
    request,
    new URL(request.url).searchParams.get("orgId") ?? undefined
  );
  if (!auth) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const entries = await listVersionLogEntries(auth.orgId, {}, 100);
  return NextResponse.json({ entries });
}
