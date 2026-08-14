// Redis-free agent scheduler tick. Run as a Coolify scheduled task (cron) every
// few minutes. It asks the app which registered agents are due (next run in the
// past, or never run) and dispatches each one through the authenticated run
// route, which executes the agent for every org and advances its last run.
//
// Idempotent by design: running it more often than an agent's cadence does
// nothing extra, because an agent is only due once its cadence has elapsed since
// its last run. This is the simplest way to run agents on cadence in production
// without a long-running worker. The BullMQ worker (scripts/worker.mjs) remains
// an alternative for those who prefer a persistent queue.
//
//   APP_URL=https://app.korrith.com SERVICE_API_TOKEN=... node scripts/agent-tick.mjs
//
// Env: APP_URL (default http://localhost:3000), SERVICE_API_TOKEN (required).

const APP_URL = (process.env.APP_URL || "http://localhost:3000").replace(/\/+$/, "");
const TOKEN = process.env.SERVICE_API_TOKEN;

if (!TOKEN) {
  console.error("SERVICE_API_TOKEN is required so the tick can call the app. Exiting.");
  process.exit(1);
}

async function main() {
  const res = await fetch(`${APP_URL}/api/agents/scheduled`, {
    headers: { authorization: `Bearer ${TOKEN}` },
  });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`scheduled -> ${res.status} ${body}`);
  }
  const { agents } = await res.json();
  const now = Date.now();
  // Due when never run (dueAt null) or the next-run time is in the past.
  const due = (agents || []).filter((a) => !a.dueAt || new Date(a.dueAt).getTime() <= now);

  if (due.length === 0) {
    console.log(`no agents due (${(agents || []).length} scheduled)`);
    return;
  }

  for (const a of due) {
    try {
      const r = await fetch(`${APP_URL}/api/agents/run`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify({ agent: a.agentId }),
      });
      const body = await r.json().catch(() => ({}));
      const summary = body.results ? JSON.stringify(body.results) : JSON.stringify(body.result || body);
      console.log(`ran ${a.agentId}: ${r.status} ${summary}`);
    } catch (e) {
      console.error(`run ${a.agentId} failed: ${e && e.message ? e.message : e}`);
    }
  }
}

main().catch((e) => {
  console.error(`agent tick failed: ${e && e.message ? e.message : e}`);
  process.exit(1);
});
