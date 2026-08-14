// Argus job runtime: a Redis-backed queue and scheduler. Reuses the existing
// Redis. The worker discovers which agents to run from the app, schedules each
// on its cadence, and on each job asks the app to run that agent (the agent
// logic lives in the app where it has the full server runtime and database
// access). The worker only schedules and dispatches.
//
// Run it as a long-running Coolify service:
//   NODE_PATH=migrator/node_modules node scripts/worker.mjs
//
// Env: REDIS_URL (required), APP_URL (default http://localhost:3000),
// SERVICE_API_TOKEN (required, the bearer the worker presents to the app),
// AGENTS (comma list fallback when discovery is unreachable, default
// "cert-watch"), AGENT_CADENCE_MINUTES (fallback cadence, default 1440),
// AGENT_DISCOVERY_MINUTES (how often to refresh the schedule, default 5).

import { Queue, Worker } from "bullmq";
import IORedis from "ioredis";

const REDIS_URL = process.env.REDIS_URL;
const APP_URL = (process.env.APP_URL || "http://localhost:3000").replace(/\/+$/, "");
const TOKEN = process.env.SERVICE_API_TOKEN;
const AGENTS = (process.env.AGENTS || "cert-watch").split(",").map((s) => s.trim()).filter(Boolean);
const CADENCE = Number(process.env.AGENT_CADENCE_MINUTES || 1440);
const DISCOVERY_MIN = Number(process.env.AGENT_DISCOVERY_MINUTES || 5);

if (!REDIS_URL) {
  console.error("REDIS_URL is required to run the Argus worker. Exiting.");
  process.exit(1);
}
if (!TOKEN) {
  console.error("SERVICE_API_TOKEN is required so the worker can call the app. Exiting.");
  process.exit(1);
}

const connection = new IORedis(REDIS_URL, { maxRetriesPerRequest: null });
const QUEUE = "argus-agents";

async function dispatch(agent) {
  const res = await fetch(`${APP_URL}/api/agents/run`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
    body: JSON.stringify({ agent }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`run ${agent} -> ${res.status} ${JSON.stringify(body)}`);
  return body;
}

// Ask the app which agents to schedule and at what cadence. Falls back to the
// AGENTS env list when discovery is unreachable, so the worker still runs.
async function desiredAgents() {
  try {
    const res = await fetch(`${APP_URL}/api/agents/scheduled`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    });
    if (res.ok) {
      const body = await res.json();
      if (Array.isArray(body.agents) && body.agents.length) {
        return body.agents.map((a) => ({
          agentId: String(a.agentId),
          cadenceMinutes: Number(a.cadenceMinutes) || CADENCE,
        }));
      }
    } else {
      console.warn(`agent discovery -> ${res.status}, using AGENTS env`);
    }
  } catch (e) {
    console.warn(`agent discovery failed (${e && e.message ? e.message : e}), using AGENTS env`);
  }
  return AGENTS.map((agentId) => ({ agentId, cadenceMinutes: CADENCE }));
}

// Reconcile the live schedule to the desired set without disturbing timers that
// are already correct: add only what is missing, replace a changed cadence, and
// remove repeatables for agents that are no longer scheduled.
async function reconcile(queue) {
  const desired = await desiredAgents();
  const existing = await queue.getRepeatableJobs();
  const existingByName = new Map(existing.map((j) => [j.name, j]));
  const desiredNames = new Set(desired.map((d) => d.agentId));

  for (let i = 0; i < desired.length; i++) {
    const { agentId, cadenceMinutes } = desired[i];
    const every = Math.max(1, cadenceMinutes) * 60 * 1000;
    const cur = existingByName.get(agentId);
    if (cur && Number(cur.every) === every) continue; // already scheduled at this cadence
    if (cur) await queue.removeRepeatableByKey(cur.key); // cadence changed; replace it
    const offset = (i % 10) * 30 * 1000; // stagger so they never all fire together
    await queue.add(
      agentId,
      { agent: agentId },
      { repeat: { every, offset }, removeOnComplete: 50, removeOnFail: 50 }
    );
    // Run once shortly after first scheduling, offset per agent.
    await queue.add(agentId, { agent: agentId }, { delay: 5000 + (i % 10) * 15000, removeOnComplete: 50 });
    console.log(`scheduled ${agentId} every ${cadenceMinutes} minutes`);
  }

  for (const j of existing) {
    if (!desiredNames.has(j.name)) {
      await queue.removeRepeatableByKey(j.key);
      console.log(`unscheduled ${j.name}`);
    }
  }
}

async function main() {
  const queue = new Queue(QUEUE, { connection });

  // Concurrency cap of 1 plus a rate limiter: even if several scheduled jobs
  // come due together, they run one at a time, so a burst cannot spike cpu.
  const worker = new Worker(
    QUEUE,
    async (job) => {
      const agent = job.data.agent;
      console.log(`running ${agent} ...`);
      const result = await dispatch(agent);
      console.log(`${agent} done: ${JSON.stringify(result)}`);
      return result;
    },
    { connection, concurrency: 1, limiter: { max: 1, duration: 5000 } }
  );
  worker.on("failed", (job, err) => console.error(`job ${job?.name} failed: ${err.message}`));

  // Reconcile on boot and then periodically, so agents built in the console are
  // picked up without redeploying. Reconciles never overlap.
  let reconciling = false;
  const tick = async () => {
    if (reconciling) return;
    reconciling = true;
    try {
      await reconcile(queue);
    } catch (e) {
      console.error(`reconcile failed: ${e && e.message ? e.message : e}`);
    } finally {
      reconciling = false;
    }
  };
  await tick();
  const timer = setInterval(tick, Math.max(1, DISCOVERY_MIN) * 60 * 1000);

  const shutdown = async () => {
    clearInterval(timer);
    await worker.close();
    await queue.close();
    await connection.quit();
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
  console.log("Argus worker running.");
}

main().catch((e) => {
  console.error(`worker failed to start: ${e && e.message ? e.message : e}`);
  process.exit(1);
});
