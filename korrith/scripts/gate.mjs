#!/usr/bin/env node
/*
 * The single local gate, hardened to run the EXACT production build so a green gate guarantees a
 * DEPLOYABLE build. Previously the gate validated types with bare `tsc --noEmit`, which runs before any
 * build exists and therefore never generates or type-checks Next's `.next/types` route and page types,
 * nor exercises the full `next build` pipeline. A route/page type error could pass `tsc` (and the gate)
 * yet fail `next build` at deploy. This orchestrator closes that gap:
 *
 *   1) `npm run build` (prisma generate + next build) - the EXACT production build, with full type
 *      validation including the generated `.next/types` route/page types. A type error here fails the gate.
 *   2) every test/*.test.mts (the DB-backed unit/integration suite).
 *   3) the smoke + parity checks, run against a standalone server started from the SAME build produced in
 *      step 1 (so the running server and the on-disk static always match - no stale-build drift).
 *
 * Any non-zero step fails the gate. The server is always stopped, even on failure.
 */
import { spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, readdirSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";
import path from "node:path";

import { loadEnvFileInto } from "./lib/env-file.mjs";

// Load .env.test (written by `npm run dev:setup`) so the build, test, smoke and parity child processes
// inherit DATABASE_URL and the SMOKE_* vars with no manual export. An explicit shell export still wins
// (override:false). When .env.test is absent the gate behaves exactly as before: no regression.
const ENV_TEST = path.resolve(process.cwd(), ".env.test");
if (existsSync(ENV_TEST)) {
  const applied = loadEnvFileInto(ENV_TEST, process.env);
  if (applied.length) console.log(`== loaded .env.test (${applied.join(", ")}) ==`);
}

const HOST = "127.0.0.1";
const PORT = process.env.GATE_PORT || "3000";
const BASE = `http://${HOST}:${PORT}`;

function step(cmd, args, extraEnv = {}) {
  const label = `${cmd} ${args.join(" ")}`;
  const r = spawnSync(cmd, args, { stdio: "inherit", env: { ...process.env, ...extraEnv } });
  if (r.status !== 0) {
    console.error(`\nGATE FAILED at: ${label} (exit ${r.status ?? "signal " + r.signal})`);
    process.exit(r.status ?? 1);
  }
}

// 1) EXACT production build with full type validation (route + page types under .next/types).
console.log("== production build: npm run build (next build type validation) ==");
step("npm", ["run", "build"]);

// 2) The DB-backed test suite.
for (const f of readdirSync("test").filter((f) => f.endsWith(".test.mts")).sort()) {
  console.log(`== test/${f} ==`);
  step("npx", ["tsx", `test/${f}`]);
}

// 3) Smoke + parity against a server started from the build produced in step 1.
cpSync(".next/static", ".next/standalone/.next/static", { recursive: true });
if (existsSync("public")) cpSync("public", ".next/standalone/public", { recursive: true });

const server = spawn("node", [".next/standalone/server.js"], { env: { ...process.env, PORT, HOSTNAME: HOST }, stdio: "inherit" });
let serverExited = false;
server.on("exit", () => { serverExited = true; });

const stopServer = () => { if (!serverExited) try { server.kill("SIGTERM"); } catch {} };
process.on("exit", stopServer);

let ready = false;
for (let i = 0; i < 60 && !serverExited; i++) {
  try { if ((await fetch(`${BASE}/api/auth/csrf`)).ok) { ready = true; break; } } catch {}
  await sleep(1000);
}
if (!ready) { console.error("\nGATE FAILED: the standalone server did not become ready"); stopServer(); process.exit(1); }

const serverChecks = ["test/smoke.mjs", "test/pptx-parity.mjs", "test/pdf-parity.mjs", "test/one-pager-parity.mjs"];
let failed = null;
for (const m of serverChecks) {
  console.log(`== ${m} ==`);
  const r = spawnSync("node", [m], { stdio: "inherit", env: { ...process.env, SMOKE_BASE_URL: process.env.SMOKE_BASE_URL || BASE } });
  if (r.status !== 0) { failed = `${m} (exit ${r.status ?? "signal " + r.signal})`; break; }
}
stopServer();
if (failed) { console.error(`\nGATE FAILED at: ${failed}`); process.exit(1); }

console.log("\nGATE OK: the production build is deployable and every test, smoke and parity check passed.");
