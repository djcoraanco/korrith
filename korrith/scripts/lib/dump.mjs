// Shared helpers for the restore scripts: locate and load the most recent dump,
// from S3 when configured, otherwise from the local BACKUP_DIR.

import { spawn } from "node:child_process";
import { readdir, readFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";
import path from "node:path";

import { s3Config, listKeys, getObject } from "./s3.mjs";

const BACKUP_DIR = process.env.BACKUP_DIR || "/tmp/korrith-backups";

// Returns { sql, source } for the newest dump, decompressed.
export async function loadLatestDump() {
  const cfg = s3Config();
  if (cfg) {
    const keys = await listKeys(cfg, cfg.prefix);
    const newest = keys.find((k) => k.key.endsWith(".sql.gz"));
    if (!newest) throw new Error("No dumps found in S3.");
    const gz = await getObject(cfg, newest.key);
    return { sql: gunzipSync(gz).toString("utf8"), source: `s3://${cfg.bucket}/${newest.key}` };
  }

  const entries = (await readdir(BACKUP_DIR).catch(() => []))
    .filter((f) => f.endsWith(".sql.gz"))
    .sort()
    .reverse();
  if (entries.length === 0) {
    throw new Error(`No dumps found in ${BACKUP_DIR} and S3 is not configured.`);
  }
  const file = path.join(BACKUP_DIR, entries[0]);
  const gz = await readFile(file);
  return { sql: gunzipSync(gz).toString("utf8"), source: file };
}

export function pgBin(name) {
  const dir = process.env.PG_BIN || "";
  return dir ? path.join(dir, name) : name;
}

// Run psql against a connection string, feeding SQL on stdin. Resolves on
// success, rejects with a non-zero exit.
export function runPsql(conn, sql, { stopOnError = true } = {}) {
  return new Promise((resolve, reject) => {
    const args = [conn, "-q"];
    if (stopOnError) args.push("-v", "ON_ERROR_STOP=1");
    const ps = spawn(pgBin("psql"), args, { stdio: ["pipe", "inherit", "inherit"] });
    ps.on("error", reject);
    ps.stdin.write(sql);
    ps.stdin.end();
    ps.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`psql exited with code ${code}`))));
  });
}

// Run a single psql command (-c) and capture stdout text.
export function psqlCapture(conn, command) {
  return new Promise((resolve, reject) => {
    const ps = spawn(pgBin("psql"), [conn, "-tAq", "-c", command], {
      stdio: ["ignore", "pipe", "inherit"],
    });
    let out = "";
    ps.stdout.on("data", (d) => (out += d.toString()));
    ps.on("error", reject);
    ps.on("close", (code) => (code === 0 ? resolve(out.trim()) : reject(new Error(`psql exited with code ${code}`))));
  });
}

// Build an admin connection string (same server, postgres database) so we can
// CREATE or DROP a scratch database.
export function adminConn(databaseUrl) {
  const u = new URL(databaseUrl);
  u.pathname = "/postgres";
  return u.toString();
}

export function withDatabase(databaseUrl, name) {
  const u = new URL(databaseUrl);
  u.pathname = `/${name}`;
  return u.toString();
}
