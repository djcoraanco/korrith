import { NextResponse } from "next/server";

import { getTenant, isClientPrincipal } from "@/lib/tenant";
import { getArgusActivity } from "@/lib/argus";

/*
 * Live argus-core activity for the dashboard watchfloor. Reports whether a sweep
 * or a scoped analysis is running right now and the real stage it is in, so the
 * radar can speed up and narrate, then return to a calm idle. Session scoped.
 */
export async function GET() {
  const tenant = await getTenant();
  if (!tenant) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (isClientPrincipal(tenant)) return NextResponse.json({ error: "Forbidden" }, { status: 403 }); // S3d: org sweep-activity is operator-only
  return NextResponse.json(getArgusActivity());
}
