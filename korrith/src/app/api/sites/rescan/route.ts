import { NextResponse } from "next/server";
import { z } from "zod";

import { getTenant, isClientPrincipal } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { scanSitePosture } from "@/lib/agents/site-posture";

/*
 * Re-scan one site's posture on demand. Same real run path as the site-posture
 * agent: a live HTTPS request and TLS handshake. Session scoped; the site must
 * belong to the caller's org.
 */
const bodySchema = z.object({ siteId: z.string().min(1) }).strict();

export async function POST(request: Request) {
  const tenant = await getTenant();
  if (!tenant) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (isClientPrincipal(tenant)) return NextResponse.json({ error: "Forbidden" }, { status: 403 }); // S3d: a client cannot rescan an arbitrary site by id

  let json: unknown;
  try {
    json = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  const parsed = bodySchema.safeParse(json);
  if (!parsed.success) return NextResponse.json({ error: "Invalid payload" }, { status: 400 });

  const site = await prisma.site.findFirst({
    where: { id: parsed.data.siteId, orgId: tenant.orgId },
    select: { id: true },
  });
  if (!site) return NextResponse.json({ error: "Site not found" }, { status: 404 });

  const result = await scanSitePosture(tenant.orgId, site.id);
  return NextResponse.json({ ok: true, result });
}
