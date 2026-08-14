#!/usr/bin/env node
/*
 * One-shot, idempotent LOCAL dev/test environment setup, so a fresh container goes from "no .env, no
 * database" to a green gate with zero manual steps: `npm run dev:setup && npm run gate`.
 *
 * It removes the recurring setup friction: the gitignored env is gone, Postgres is down and needs trust
 * auth for the local test DB, the korrith DB is absent, the Prisma client is stale, and the smoke/parity
 * stage needs DATABASE_URL + SMOKE_* and a seeded owner with a KNOWN password (the seed's update branch
 * never resets passwordHash).
 *
 * SECURITY (load-bearing): everything here is LOCAL-SANDBOX ONLY and fail-closed. The safety guard runs
 * FIRST and refuses to do anything unless (a) the explicit dev flag is set AND (b) DATABASE_URL points at
 * localhost / 127.0.0.1. The deterministic known test password and the auto-written env exist ONLY for
 * the local sandbox behind that guard; they are NEVER applied to a remote DB. The PRODUCTION seed path
 * (prisma/seed.ts) is UNCHANGED and keeps its first-login-reset behavior with no known password; this
 * script sets the known password OUT OF BAND, only for the local owner, only past the guard. The test
 * AUTH_SECRET is a clearly-marked test value, unrelated to any real or prod secret. .env.test is
 * gitignored.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import { parseEnvFile } from "./lib/env-file.mjs";

export const DEV_FLAG = "KORRITH_DEV_SETUP";
export const ENV_TEST_PATH = path.resolve(process.cwd(), ".env.test");

// Deterministic, LOCAL-SANDBOX-ONLY test values. Clearly marked; never a real or prod secret/password.
export const TEST_DEFAULTS = {
  DB_PORT: process.env.KORRITH_DB_PORT || "5432",
  DB_NAME: "korrith",
  DB_USER: "postgres",
  AUTH_SECRET: "korrith-test-only-auth-secret-not-a-real-or-prod-secret-do-not-use-in-production",
  AUTH_URL: "http://127.0.0.1:3000",
  SMOKE_EMAIL: "owner@korrith.com",
  // The deterministic smoke password. Applied to the LOCAL owner only, only past the guard, so smoke
  // login is reproducible. It is explicitly a sandbox value and is never used by the production seed.
  SMOKE_PASSWORD: "korrith-dev-smoke-password-local-sandbox-only",
};

// The hosts we accept as "local" for the safety guard. Anything else fails closed.
const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"]);

// Parse the host out of a postgres connection URL. Returns null when it cannot be determined (treated as
// non-local by the guard: fail closed).
export function databaseUrlHost(databaseUrl) {
  if (!databaseUrl || typeof databaseUrl !== "string") return null;
  try {
    // The URL parser handles postgres:// and postgresql://; normalise the scheme it does not know.
    const u = new URL(databaseUrl.replace(/^postgres(ql)?:\/\//, "http://"));
    return u.hostname || null;
  } catch {
    return null;
  }
}

// True only for a localhost / 127.0.0.1 database.
export function isLocalDatabaseUrl(databaseUrl) {
  const host = databaseUrlHost(databaseUrl);
  return host != null && LOCAL_HOSTS.has(host);
}

// THE SAFETY GUARD. Fail-closed: throws unless the explicit dev flag is set AND the database is local.
// Pure and exported so the gate's assurance can prove it refuses a non-local DB. Nothing else in this
// script runs until this passes.
export function assertDevSetupAllowed({ databaseUrl, devFlag } = {}) {
  if (devFlag !== "1" && devFlag !== "true") {
    throw new Error(`refusing to run: the explicit dev flag ${DEV_FLAG}=1 is not set (this is a local-sandbox-only setup)`);
  }
  if (!isLocalDatabaseUrl(databaseUrl)) {
    const host = databaseUrlHost(databaseUrl);
    throw new Error(`refusing to run: DATABASE_URL must point at a local database (localhost / 127.0.0.1), got host ${host ?? "<unparseable>"}. This setup never touches a remote database.`);
  }
  return true;
}

// ---- helpers (only reached AFTER the guard passes) --------------------------------------------------

function log(msg) { console.log(`[dev-setup] ${msg}`); }

function psql(port, db, sql, { capture = false } = {}) {
  const args = ["-U", TEST_DEFAULTS.DB_USER, "-h", "127.0.0.1", "-p", String(port), "-d", db, "-tAc", sql];
  const r = spawnSync("psql", args, { encoding: "utf8" });
  if (r.status !== 0 && !capture) throw new Error(`psql failed: ${(r.stderr || "").trim()}`);
  return (r.stdout || "").trim();
}

function pgReachable(port) {
  const r = spawnSync("pg_isready", ["-h", "127.0.0.1", "-p", String(port), "-q"], { encoding: "utf8" });
  return r.status === 0;
}

// Ensure localhost (and only localhost) uses trust auth for the local test DB, then reload. Idempotent.
function ensureLocalTrustAuth() {
  const hbaCandidates = [
    "/etc/postgresql/16/main/pg_hba.conf",
    "/etc/postgresql/15/main/pg_hba.conf",
    "/etc/postgresql/14/main/pg_hba.conf",
  ];
  const hba = hbaCandidates.find((p) => existsSync(p));
  if (!hba) return; // managed elsewhere; nothing to do
  let content;
  try { content = readFileSync(hba, "utf8"); } catch { return; }
  // Flip ONLY the 127.0.0.1/32 and ::1/128 host lines to trust (local-only). Never broadens to other hosts.
  const next = content
    .replace(/^(host\s+\S+\s+\S+\s+127\.0\.0\.1\/32\s+)\S+$/gm, "$1trust")
    .replace(/^(host\s+\S+\s+\S+\s+::1\/128\s+)\S+$/gm, "$1trust");
  if (next !== content) {
    try { writeFileSync(hba, next); log("set localhost trust auth for the test DB (pg_hba.conf)"); } catch { /* not writable: assume managed */ }
  }
}

function ensurePostgresUp(port) {
  if (pgReachable(port)) { log(`Postgres already up on :${port}`); return; }
  ensureLocalTrustAuth();
  // Start the local cluster. If its configured port differs from the target, override the port.
  let clusterPort = null;
  try {
    const lst = execFileSync("pg_lsclusters", ["--no-header"], { encoding: "utf8" });
    const line = lst.split(/\r?\n/).find((l) => l.trim());
    if (line) clusterPort = line.trim().split(/\s+/)[2] || null;
  } catch { /* pg_lsclusters absent: try a plain start */ }
  const startArgs = ["16", "main", "start"];
  if (clusterPort && String(clusterPort) !== String(port)) startArgs.push("-o", `-p ${port}`);
  const r = spawnSync("pg_ctlcluster", startArgs, { encoding: "utf8" });
  if (r.status !== 0 && !pgReachable(port)) {
    throw new Error(`could not start Postgres on :${port}: ${(r.stderr || r.stdout || "").trim()}`);
  }
  // Trust auth needs a reload to take effect if the cluster was already running with scram earlier.
  spawnSync("pg_ctlcluster", ["16", "main", "reload"], { encoding: "utf8" });
  // Wait briefly for readiness.
  for (let i = 0; i < 20 && !pgReachable(port); i++) { spawnSync("sleep", ["0.5"]); }
  if (!pgReachable(port)) throw new Error(`Postgres did not become ready on :${port}`);
  log(`started Postgres on :${port}`);
}

function ensureDatabase(port, dbName) {
  const exists = psql(port, "postgres", `SELECT 1 FROM pg_database WHERE datname='${dbName}'`, { capture: true });
  if (exists.trim() === "1") { log(`database ${dbName} already present`); return; }
  psql(port, "postgres", `CREATE DATABASE ${dbName}`);
  log(`created database ${dbName}`);
}

function run(cmd, args, env) {
  const r = spawnSync(cmd, args, { stdio: "inherit", env });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")} failed (exit ${r.status})`);
}

// Build the .env.test contents deterministically, preserving an already-present SMOKE_CLIENT_ID.
function renderEnvTest(databaseUrl, smokeClientId) {
  const lines = [
    "# Local-sandbox-only test env, written by scripts/dev-setup.mjs. Gitignored. NOT the prod .env.",
    "# The AUTH_SECRET and SMOKE_PASSWORD below are clearly-marked TEST values, never real/prod secrets.",
    `DATABASE_URL=${databaseUrl}`,
    `AUTH_SECRET=${TEST_DEFAULTS.AUTH_SECRET}`,
    `AUTH_URL=${TEST_DEFAULTS.AUTH_URL}`,
    `AUTH_TRUST_HOST=true`,
    `SMOKE_EMAIL=${TEST_DEFAULTS.SMOKE_EMAIL}`,
    `SMOKE_PASSWORD=${TEST_DEFAULTS.SMOKE_PASSWORD}`,
  ];
  if (smokeClientId) lines.push(`SMOKE_CLIENT_ID=${smokeClientId}`);
  return lines.join("\n") + "\n";
}

function existingEnvTest() {
  try { return parseEnvFile(readFileSync(ENV_TEST_PATH, "utf8")); } catch { return {}; }
}

function ensureGitignored() {
  const giPath = path.resolve(process.cwd(), ".gitignore");
  let gi = "";
  try { gi = readFileSync(giPath, "utf8"); } catch { return; }
  if (!gi.split(/\r?\n/).some((l) => l.trim() === ".env.test")) {
    writeFileSync(giPath, gi + (gi.endsWith("\n") ? "" : "\n") + ".env.test\n");
    log("added .env.test to .gitignore");
  }
}

// Seed, force the LOCAL owner's password to the deterministic SMOKE_PASSWORD (out of band: the prod seed
// never does this), and read the smoke client id. Done in-process via Prisma so it is gated past the
// safety check. Returns the smoke client id (or null).
async function seedAndPrepare(env) {
  // The committed seed is idempotent (upserts); run it to ensure org/owner/fixtures exist.
  run("npx", ["tsx", "prisma/seed.ts"], env);

  const { PrismaClient } = await import("@prisma/client");
  const bcrypt = (await import("bcryptjs")).default;
  const prisma = new PrismaClient({ datasources: { db: { url: env.DATABASE_URL } } });
  try {
    // Force the known password ONLY for the local owner, ONLY here (past the guard). This is the piece
    // the production seed deliberately does not do.
    const owner = await prisma.user.findUnique({ where: { email: TEST_DEFAULTS.SMOKE_EMAIL }, select: { id: true } });
    if (owner) {
      const passwordHash = await bcrypt.hash(TEST_DEFAULTS.SMOKE_PASSWORD, 12);
      await prisma.user.update({ where: { id: owner.id }, data: { passwordHash } });
      log("set the local test owner password to the deterministic SMOKE_PASSWORD (sandbox only)");
    }
    const smokeClient = await prisma.client.findFirst({ where: { name: "Northwind" }, select: { id: true } });
    return smokeClient?.id ?? null;
  } finally {
    await prisma.$disconnect();
  }
}

async function main() {
  const databaseUrl = process.env.DATABASE_URL || `postgresql://${TEST_DEFAULTS.DB_USER}@127.0.0.1:${TEST_DEFAULTS.DB_PORT}/${TEST_DEFAULTS.DB_NAME}`;

  // 1) SAFETY GUARD FIRST. Nothing below runs unless this passes.
  assertDevSetupAllowed({ databaseUrl, devFlag: process.env[DEV_FLAG] });
  log("safety guard passed (dev flag set, local database)");

  const port = databaseUrlHost(databaseUrl) && databaseUrl.match(/:(\d+)\//) ? databaseUrl.match(/:(\d+)\//)[1] : TEST_DEFAULTS.DB_PORT;

  // 2) Write/ensure .env.test (preserving an existing SMOKE_CLIENT_ID until we re-read it below).
  ensureGitignored();
  const prevClientId = existingEnvTest().SMOKE_CLIENT_ID || null;
  writeFileSync(ENV_TEST_PATH, renderEnvTest(databaseUrl, prevClientId));
  log(`wrote ${path.basename(ENV_TEST_PATH)}`);

  // 3) Postgres up (+ localhost trust) and the korrith DB present.
  ensurePostgresUp(port);
  ensureDatabase(port, TEST_DEFAULTS.DB_NAME);

  // The env every child process inherits: the deterministic test values plus the resolved DATABASE_URL.
  const childEnv = {
    ...process.env,
    DATABASE_URL: databaseUrl,
    AUTH_SECRET: TEST_DEFAULTS.AUTH_SECRET,
    AUTH_URL: TEST_DEFAULTS.AUTH_URL,
    AUTH_TRUST_HOST: "true",
    SMOKE_EMAIL: TEST_DEFAULTS.SMOKE_EMAIL,
    SMOKE_PASSWORD: TEST_DEFAULTS.SMOKE_PASSWORD,
    // The deterministic owner password the seed should create the owner WITH on a fresh DB, so it matches
    // SMOKE_PASSWORD even before the explicit reset below. The prod seed default is unchanged when unset.
    SEED_OWNER_PASSWORD: TEST_DEFAULTS.SMOKE_PASSWORD,
  };

  // 4) Fresh Prisma client + migrations.
  log("prisma generate");
  run("npx", ["prisma", "generate"], childEnv);
  log("prisma migrate deploy");
  run("npx", ["prisma", "migrate", "deploy"], childEnv);

  // 5) Seed, set the known local password, capture the smoke client id, and persist it to .env.test.
  const smokeClientId = await seedAndPrepare(childEnv);
  writeFileSync(ENV_TEST_PATH, renderEnvTest(databaseUrl, smokeClientId));
  log(`wrote SMOKE_CLIENT_ID=${smokeClientId ?? "<none>"} to .env.test`);

  log("done. Run `npm run gate` for a full green run with no manual env exports.");
}

// Only run when invoked directly (so tests can import the guard without executing the setup).
const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);
if (invokedDirectly) {
  main().catch((e) => { console.error(`[dev-setup] ${e instanceof Error ? e.message : e}`); process.exit(1); });
}
