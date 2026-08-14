import { NextResponse } from "next/server";
import { z } from "zod";

import { authorizeServiceRequest } from "@/lib/service-auth";
import { getTenant } from "@/lib/tenant";
import { triggerBackgroundSweep, manualSweepState } from "@/lib/background-sweep";

// Server route that triggers a manual "Run sweep": the FULL pipeline, the same one the scheduler runs, on
// demand. It sweeps every active client AND the estate (so the reasoning layer, the recommendations source
// state, the initiatives, the approvals and the composed-agent readouts all re-evaluate for BOTH scopes),
// then records the sweep-class agents' run so the last-run telemetry is honest. Reachable by a logged in
// operator (from the Argus console) or by n8n and agents with the service token.
//
// The full sweep takes minutes, so it runs DECOUPLED from this request as a detached background run (the
// same long-lived process the scheduler ticks on), and this handler returns immediately. That way the sweep
// completes regardless of whether the operator stays on the page; previously it was awaited in-request, so a
// navigation or timeout abandoned it. A second trigger while one is running reflects the running sweep
// rather than starting a concurrent duplicate. The UI reads running/complete from the real sweep state.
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

  // Start the full sweep in the background and return immediately. The run is decoupled from this request,
  // so it completes even if the operator navigates away; a second trigger while one is running reflects the
  // running sweep (no concurrent duplicate). The UI polls the real sweep state for progress and completion.
  const { started, alreadyRunning } = await triggerBackgroundSweep(auth.orgId, trigger);
  // When the lock is already held, this is the HONEST already-in-progress case (a 200, never an error): the
  // click attached to the running sweep, it did NOT start a new one. Return the current run's state so the UI
  // can show it immediately, distinct from a genuine start.
  if (alreadyRunning) {
    const state = await manualSweepState(auth.orgId);
    return NextResponse.json({ ok: true, background: true, started: false, alreadyRunning: true, state });
  }
  return NextResponse.json({ ok: true, background: true, started, alreadyRunning: false });
}
