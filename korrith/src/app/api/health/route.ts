import { NextResponse } from "next/server";

/*
 * Liveness endpoint for the container HEALTHCHECK (Dockerfile, AVD-DS-0026). Deliberately lightweight and
 * dependency-free (no database, no auth): it answers 200 when the Next.js server process is up and serving,
 * which is exactly what a liveness check should verify. Readiness (database, migrations) is handled by the
 * entrypoint's migrate-on-boot step, not here, so a transient database blip never fails liveness and
 * restarts a healthy server. Public by design (no secret, no scope), so the client boundary is not engaged.
 */
export const dynamic = "force-dynamic";

export function GET() {
  return NextResponse.json({ status: "ok" }, { status: 200 });
}
