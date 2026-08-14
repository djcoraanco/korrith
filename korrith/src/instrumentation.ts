/*
 * Next.js instrumentation. Runs once when the server process boots. We use it to
 * start the in-process scheduler (gated by KORRITH_SCHEDULER) in the Node.js
 * runtime only, so the long-running app fires enabled agents on their cadence
 * without an external worker. State is recovered from the database on every tick,
 * so this is safe across restarts.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { ensureSchedulerStarted } = await import("@/lib/scheduler");
    await ensureSchedulerStarted();
  }
}
