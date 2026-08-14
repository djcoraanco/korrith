import { NextResponse } from "next/server";

import { getTenant, isClientPrincipal } from "@/lib/tenant";
import { manualSweepState } from "@/lib/background-sweep";
import { withTimeout } from "@/lib/concurrency";

/*
 * The honest manual-sweep state for the session's org: whether a background "Run sweep" is running right
 * now and when it last finished, read from the real sweep flag (truthful across a navigation, since the run
 * is decoupled from any request). The UI polls this for progress and completion instead of holding the
 * trigger request open. Session scoped.
 *
 * NEVER 5xx: the detached sweep can briefly starve the in-process web server at peak concurrency, so this
 * endpoint must stay answerable. It is a cheap single-row read, bounded by a short timeout; on any transient
 * read failure it returns an honest "momentarily unavailable" 200 (so the poller keeps its last-known state
 * and reads continuity), never a 503 that would show as a break in the progress view.
 */
export async function GET() {
  let tenant;
  try {
    tenant = await getTenant();
  } catch {
    // A transient session/store read failure is momentary, not an auth failure: read continuity, never 5xx.
    return NextResponse.json({ momentarilyUnavailable: true });
  }
  if (!tenant) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (isClientPrincipal(tenant)) return NextResponse.json({ error: "Forbidden" }, { status: 403 }); // S3d: org sweep-state is operator-only
  try {
    const state = await withTimeout(manualSweepState(tenant.orgId), 2_500, "sweep-state read");
    return NextResponse.json(state);
  } catch {
    // The flag read hung or failed transiently (peak-load DB contention): honest momentarily-unavailable,
    // never a 5xx. The poller keeps its last-known progress and retries on the next tick.
    return NextResponse.json({ momentarilyUnavailable: true });
  }
}
