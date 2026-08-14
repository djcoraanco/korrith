import { NextResponse } from "next/server";
import { z } from "zod";

import { getTenant, isClientPrincipal } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { runClientSweep } from "@/lib/argus";

/*
 * Run an Argus sweep scoped to one client: rescan its site domains with the real
 * site-posture agent and run a reasoning pass over the client. Session scoped;
 * the client must belong to the caller's org. No simulated runs.
 */
const bodySchema = z.object({ clientId: z.string().min(1) }).strict();

export async function POST(request: Request) {
  const tenant = await getTenant();
  if (!tenant) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  // Client-login S1: a sweep is an outbound, operator-only action. A client principal is denied outright
  // (never "own scope only" -- fully denied), so a client can trigger no scanning or cost.
  if (isClientPrincipal(tenant)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  let json: unknown;
  try {
    json = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  const parsed = bodySchema.safeParse(json);
  if (!parsed.success) return NextResponse.json({ error: "Invalid payload" }, { status: 400 });

  const client = await prisma.client.findFirst({
    where: { id: parsed.data.clientId, orgId: tenant.orgId },
    select: { id: true },
  });
  if (!client) return NextResponse.json({ error: "Client not found" }, { status: 404 });

  const result = await runClientSweep(tenant.orgId, client.id, {
    authorId: tenant.userId,
    triggeredByType: "user",
    triggeredByLabel: tenant.name?.trim() || tenant.email || "Operator",
  });
  return NextResponse.json({ ok: true, result });
}
