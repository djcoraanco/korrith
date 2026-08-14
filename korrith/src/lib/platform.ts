import os from "os";
import dns from "node:dns/promises";

import Redis from "ioredis";

import { prisma } from "@/lib/prisma";
import {
  getHostingerData,
  hostingerConfigured,
  ESTATE_FALLBACK_IPV4,
  type HostingerMetric,
} from "@/lib/hostinger";
import { backupVerifyState, type BackupVerifyStateInfo } from "@/lib/agents/backup-verify";

/*
 * Server side platform telemetry for the Dashboard. Live from the Hostinger VPS
 * API where it exposes the data, the container runtime as a labeled fallback for
 * the resource gauges, and a clearly labeled placeholder only where the API
 * genuinely does not expose the value. Nothing is fabricated. Runs on the server.
 */

export type Source = "hostinger" | "host" | "fallback" | "placeholder" | "live";
export type Tone = "green" | "amber" | "red";

export type Metric = {
  label: string;
  value: string;
  pct: number;
  source: Source;
};

export type CellData = {
  status: string;
  tone: Tone;
  l1: string;
  l2: string;
};

const clampPct = (n: number) => Math.max(0, Math.min(100, Math.round(n)));
const gb = (bytes: number) => bytes / 1024 ** 3;

function ago(date: Date) {
  const mins = Math.round((Date.now() - date.getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}

function fmtDuration(ms: number) {
  const secs = Math.max(0, Math.round(ms / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const rem = mins % 60;
  return rem ? `${hrs}h ${rem}m` : `${hrs}h`;
}

function fmtUptime(seconds: number) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  if (d > 0) return `${d}d ${h}h`;
  const m = Math.floor((seconds % 3600) / 60);
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

const isPct = (unit: string) => /%/.test(unit);

// Convert a metric value to megabytes based on its unit string.
function toMb(value: number, unit: string): number {
  const u = unit.trim().toLowerCase();
  if (u === "b" || u === "byte" || u === "bytes") return value / 1024 / 1024;
  if (u === "kb" || u === "kib") return value / 1024;
  if (u === "mb" || u === "mib" || u === "") return value;
  if (u === "gb" || u === "gib") return value * 1024;
  if (u === "tb" || u === "tib") return value * 1024 * 1024;
  return value;
}

// ---- Container runtime fallback (only used when the API call fails) ----------

async function systemHealth(): Promise<{ cpu: Metric; memory: Metric; disk: Metric }> {
  const cores = os.cpus().length || 1;
  const load = os.loadavg()[0] || 0;
  const cpuPct = clampPct((load / cores) * 100);

  const total = os.totalmem();
  const free = os.freemem();
  const memPct = clampPct(((total - free) / total) * 100);

  let disk: Metric = { label: "disk", value: "not available", pct: 0, source: "placeholder" };
  try {
    const { statfs } = await import("fs/promises");
    const fs = await (statfs as unknown as (p: string) => Promise<{
      blocks: number;
      bfree: number;
      bsize: number;
    }>)("/");
    const totalDisk = fs.blocks * fs.bsize;
    const usedDisk = totalDisk - fs.bfree * fs.bsize;
    disk = {
      label: "disk",
      value: `${gb(usedDisk).toFixed(0)} / ${gb(totalDisk).toFixed(0)} gb`,
      pct: clampPct((usedDisk / totalDisk) * 100),
      source: "fallback",
    };
  } catch {
    // leave placeholder
  }

  return {
    cpu: { label: "cpu", value: `${cpuPct}%`, pct: cpuPct, source: "fallback" },
    memory: {
      label: "memory",
      value: `${gb(total - free).toFixed(1)} / ${gb(total).toFixed(0)} gb`,
      pct: memPct,
      source: "fallback",
    },
    disk,
  };
}

// ---- Service status pills ----------------------------------------------------

export type ServiceStatus = { name: string; state: "ok" | "down" | "placeholder" };

// HTTP health probe with an honest tri-state. A 2xx is ok. A 5xx is real
// evidence the service answered but is unhealthy, so down. Anything else the
// service returned (401, 403, 404) we cannot read as a health signal, and a
// network error or timeout means we could not reach it at all: both are "cannot
// verify", reported as n/a (placeholder), never a misleading down.
async function probe(url: string, headers?: Record<string, string>): Promise<ServiceStatus["state"]> {
  try {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(3000), cache: "no-store" });
    if (res.ok) return "ok";
    if (res.status >= 500) return "down";
    return "placeholder";
  } catch {
    return "placeholder";
  }
}

// Real Redis liveness: connect and PING. A PONG proves it up. A failed
// connection is "cannot verify" (n/a), never down: from the app container that
// could be a network or config issue rather than redis being down.
async function redisPing(url: string): Promise<ServiceStatus["state"]> {
  const client = new Redis(url, {
    maxRetriesPerRequest: 1,
    enableOfflineQueue: false,
    lazyConnect: true,
    connectTimeout: 2500,
    retryStrategy: () => null,
  });
  try {
    await client.connect();
    return (await client.ping()) === "PONG" ? "ok" : "placeholder";
  } catch {
    return "placeholder";
  } finally {
    client.disconnect();
  }
}

// The app's own liveness. This runs inside the serving Next.js process, so it is
// a self-check, not a remote probe: we confirm the runtime is responsive by
// completing an event-loop turn and checking that core globals are intact. If the
// process were genuinely wedged this code would not execute at all. A thrown error
// or a runtime that fails the sanity check reports "down" rather than a bare "ok".
async function appSelfCheck(): Promise<ServiceStatus["state"]> {
  try {
    await new Promise<void>((resolve) => setImmediate(resolve));
    const healthy =
      typeof process.uptime === "function" &&
      process.uptime() > 0 &&
      typeof fetch === "function";
    return healthy ? "ok" : "down";
  } catch {
    return "down";
  }
}

async function serviceStatus(): Promise<ServiceStatus[]> {
  // Postgres is a direct dependency we query ourselves, so a failure here is real
  // evidence, not "cannot verify".
  let pg: ServiceStatus["state"] = "ok";
  try {
    await prisma.$queryRaw`SELECT 1`;
  } catch {
    pg = "down";
  }

  // Every target is read from the environment; no host is hardcoded. A service
  // with no configured way to reach it stays n/a (placeholder).
  const trim = (u?: string) => (u ? u.replace(/\/+$/, "") : "");
  const na: ServiceStatus["state"] = "placeholder";

  const redisState = async (): Promise<ServiceStatus["state"]> => {
    if (process.env.REDIS_URL) return redisPing(process.env.REDIS_URL);
    if (process.env.REDIS_HEALTH_URL) return probe(process.env.REDIS_HEALTH_URL);
    return na;
  };

  const n8nUrl =
    process.env.N8N_HEALTH_URL || (process.env.N8N_URL ? `${trim(process.env.N8N_URL)}/healthz` : "");

  // Coolify: its /api/health endpoint, or an explicit health url. A bearer token
  // is sent when provided. If the endpoint needs credentials we do not have it
  // answers 401/403, which reads as n/a (cannot verify), not down.
  const coolifyUrl =
    process.env.COOLIFY_HEALTH_URL ||
    (process.env.COOLIFY_URL ? `${trim(process.env.COOLIFY_URL)}/api/health` : "");
  const coolifyHeaders = process.env.COOLIFY_API_TOKEN
    ? { Authorization: `Bearer ${process.env.COOLIFY_API_TOKEN}` }
    : undefined;

  // Tailscale: a real signal only. A tailnet-only health url proves the path, or
  // the Tailscale API confirms the tailnet with an api key. The metrics agent is
  // intentionally not running, so it is never used here. No signal -> n/a.
  const tailscaleState = async (): Promise<ServiceStatus["state"]> => {
    if (process.env.TAILSCALE_HEALTH_URL) return probe(process.env.TAILSCALE_HEALTH_URL);
    if (process.env.TAILSCALE_API_KEY && process.env.TAILSCALE_TAILNET) {
      return probe(
        `https://api.tailscale.com/api/v2/tailnet/${encodeURIComponent(process.env.TAILSCALE_TAILNET)}/devices`,
        { Authorization: `Bearer ${process.env.TAILSCALE_API_KEY}` }
      );
    }
    return na;
  };

  const [redis, n8n, coolify, tailscale] = await Promise.all([
    redisState(),
    n8nUrl ? probe(n8nUrl) : Promise.resolve(na),
    coolifyUrl ? probe(coolifyUrl, coolifyHeaders) : Promise.resolve(na),
    tailscaleState(),
  ]);

  // The "app" service is this Next.js process. This telemetry is rendered by the
  // app itself, so reaching this line is real evidence the process is up and
  // serving requests. We add a lightweight self-check that the runtime is
  // responsive (an event-loop turn completes and core globals are intact) rather
  // than asserting a bare positive default. A genuine outage cannot report from
  // here at all, in which case the page never renders.
  const appState: ServiceStatus["state"] = await appSelfCheck();

  return [
    { name: "app", state: appState },
    { name: "postgres", state: pg },
    { name: "redis", state: redis },
    { name: "n8n", state: n8n },
    { name: "coolify", state: coolify },
    { name: "tailscale", state: tailscale },
  ];
}

// ---- Off-box database backup status (Phase 1.5, BackupRun + backup-verify) ---

// The estate's OWN off-box DB backup, read from two real sources, kept separate
// from the Hostinger VPS restore points:
//   - existence/recency: the latest SUCCESSFUL BackupRun (kind "backup"), the row
//     scripts/backup.mjs writes after a gzipped pg_dump lands off-site in B2.
//   - restore-test: the latest backup-verify outcome (an actual restore into a
//     disposable scratch DB), org-scoped. Null/unavailable reads as "pending".
// No fabrication: a backup time only when a real successful BackupRun exists, and
// "verified" only when backup-verify actually restored a backup.
type OffBoxBackup = { lastBackupAt: Date | null; verify: BackupVerifyStateInfo | null };

async function offBoxBackupState(orgId?: string): Promise<OffBoxBackup> {
  const [last, verify] = await Promise.all([
    prisma.backupRun
      .findFirst({ where: { kind: "backup", status: "success" }, orderBy: { createdAt: "desc" }, select: { createdAt: true } })
      .catch(() => null),
    orgId ? backupVerifyState(orgId).catch(() => null) : Promise.resolve(null),
  ]);
  // The TRUE latest off-box backup = the newest of the BackupRun ledger and the actual B2 file the restore-test
  // last saw (verify.backupAt). The ledger alone can lag a manual/today's backup (it is written only by
  // scripts/backup.mjs and is best-effort); taking the max reflects reality, including today's backup.
  const ledgerAt = last?.createdAt ?? null;
  const b2At = verify?.backupAt ?? null;
  const lastBackupAt = ledgerAt && b2At ? (ledgerAt.getTime() >= b2At.getTime() ? ledgerAt : b2At) : (ledgerAt ?? b2At);
  return { lastBackupAt, verify };
}

// ---- Resource gauges from Hostinger metrics ---------------------------------

function pctMetric(label: string, m: HostingerMetric): Metric {
  if (m && isPct(m.unit)) {
    return { label, value: `${Math.round(m.value)}%`, pct: clampPct(m.value), source: "hostinger" };
  }
  return { label, value: "not exposed", pct: 0, source: "placeholder" };
}

function usedTotalMetric(
  label: string,
  m: HostingerMetric,
  totalMb: number | null,
  unitOut: "gb" | "tb"
): Metric | null {
  if (totalMb == null) return null;
  let usedMb: number | null = null;
  if (m && isPct(m.unit)) usedMb = (totalMb * m.value) / 100;
  else if (m) usedMb = toMb(m.value, m.unit);
  if (usedMb == null) return null;
  const div = unitOut === "tb" ? 1024 * 1024 : 1024;
  const dp = unitOut === "tb" ? 3 : 0;
  return {
    label,
    value: `${(usedMb / div).toFixed(dp)} / ${(totalMb / div).toFixed(0)} ${unitOut}`,
    pct: clampPct((usedMb / totalMb) * 100),
    source: "hostinger",
  };
}

// ---- Host metrics agent (true host figures over Tailscale) ------------------

// A small read-only agent runs on the VPS (scripts/metrics-agent.mjs), reachable
// only over Tailscale, and reports true host cpu, memory and disk. Read server
// side via METRICS_AGENT_URL, never exposed publicly. Returns null when not
// configured or unreachable.
async function hostAgentMetrics(): Promise<{ cpu: Metric; memory: Metric; disk: Metric } | null> {
  const url = process.env.METRICS_AGENT_URL;
  if (!url) return null;
  try {
    const headers: Record<string, string> = {};
    if (process.env.METRICS_AGENT_TOKEN) headers.authorization = `Bearer ${process.env.METRICS_AGENT_TOKEN}`;
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(3000), cache: "no-store" });
    if (!res.ok) return null;
    const d = (await res.json()) as {
      cpu?: { pct?: number };
      memory?: { usedGb?: number; totalGb?: number; pct?: number };
      disk?: { usedGb?: number; totalGb?: number; pct?: number };
    };
    const cpuPct = Number(d?.cpu?.pct);
    if (!Number.isFinite(cpuPct)) return null;
    const mem = d.memory ?? {};
    const disk = d.disk ?? {};
    const usedTotal = (u?: number, t?: number, unit = "gb") =>
      u != null && t != null ? `${Number(u).toFixed(unit === "gb" ? 1 : 0)} / ${Number(t).toFixed(0)} ${unit}` : null;
    return {
      cpu: { label: "cpu", value: `${clampPct(cpuPct)}%`, pct: clampPct(cpuPct), source: "host" },
      memory: {
        label: "memory",
        value: usedTotal(mem.usedGb, mem.totalGb) ?? `${clampPct(Number(mem.pct))}%`,
        pct: clampPct(Number(mem.pct)),
        source: "host",
      },
      disk: {
        label: "disk",
        value: usedTotal(disk.usedGb, disk.totalGb, "gb")?.replace(".0 ", " ") ?? `${clampPct(Number(disk.pct))}%`,
        pct: clampPct(Number(disk.pct)),
        source: "host",
      },
    };
  } catch {
    return null;
  }
}

// ---- Public telemetry --------------------------------------------------------

export async function getPlatformTelemetry(orgId?: string) {
  const host = await getHostingerData();
  const [services, offBackup] = await Promise.all([serviceStatus(), offBoxBackupState(orgId)]);

  // Bandwidth from Hostinger when available, otherwise a labeled placeholder.
  let bandwidth: Metric = { label: "bandwidth", value: "not wired", pct: 0, source: "placeholder" };
  if (host?.metrics && host.vm?.bandwidthMb != null) {
    const total = host.vm.bandwidthMb;
    const inMb = host.metrics.incoming ? toMb(host.metrics.incoming.value, host.metrics.incoming.unit) : 0;
    const outMb = host.metrics.outgoing ? toMb(host.metrics.outgoing.value, host.metrics.outgoing.unit) : 0;
    const usedMb = inMb + outMb;
    bandwidth = {
      label: "bandwidth",
      value: `${(usedMb / (1024 * 1024)).toFixed(3)} / ${(total / (1024 * 1024)).toFixed(0)} tb`,
      pct: clampPct((usedMb / total) * 100),
      source: "hostinger",
    };
  }

  // Resource gauges, in order of truth: Hostinger host metrics when the plan
  // actually exposes them, then the read-only metrics agent on the VPS (true
  // host over Tailscale), and only as a last resort the app container reading,
  // clearly labeled. An honest "not exposed" remains only if none work.
  let metrics: Metric[];
  const hostCpu = host?.metrics ? pctMetric("cpu", host.metrics.cpu) : null;
  const hostMem = host?.metrics ? pctMetric("memory", host.metrics.ram) : null;
  if (hostCpu?.source === "hostinger" && hostMem?.source === "hostinger") {
    const disk =
      usedTotalMetric("disk", host!.metrics!.disk, host?.vm?.diskMb ?? null, "gb") ?? {
        label: "disk",
        value: "not exposed",
        pct: 0,
        source: "placeholder" as Source,
      };
    metrics = [hostCpu, hostMem, disk, bandwidth];
  } else {
    const agent = await hostAgentMetrics();
    if (agent) {
      metrics = [agent.cpu, agent.memory, agent.disk, bandwidth];
    } else {
      const sys = await systemHealth();
      metrics = [sys.cpu, sys.memory, sys.disk, bandwidth];
    }
  }

  // Infra header line.
  let headerLine: string;
  if (host?.vm) {
    const v = host.vm;
    const parts = [v.plan.toLowerCase()];
    if (v.cpus != null) parts.push(`${v.cpus} vcpu`);
    if (v.memoryMb != null) parts.push(`${Math.round(v.memoryMb / 1024)} gb`);
    if (v.diskMb != null) parts.push(`${Math.round(v.diskMb / 1024)} gb`);
    if (host.metrics?.uptimeSeconds != null) parts.push(`up ${fmtUptime(host.metrics.uptimeSeconds)}`);
    headerLine = parts.join(" · ");
  } else {
    headerLine = "vps · hostinger not wired";
  }

  // Malware scanner (Monarx). Honest placeholder when the agent is not installed
  // or the endpoint returns no data.
  let malware: CellData;
  if (host?.malware) {
    const mw = host.malware;
    const threats = mw.threats ?? 0;
    const scanned = mw.scannedFiles ?? 0;

    // What the Monarx endpoint actually returns (confirmed via the owner /diag
    // dump): scan_started_at ~= now, scan_ended_at null, all counts 0, on every
    // call. It reports a perpetual just-started scan and does NOT expose the last
    // completed scan hPanel shows. So three honest cases:
    //
    //  1. A genuine completed scan (scan_ended_at present): show the real
    //     summary. Kept for if/when the API ever returns one.
    //  2. A genuine in-progress scan with real partial progress (some files
    //     scanned, no end, started within minutes): show scanning with the count.
    //  3. The perpetual t=0 reading (no end, zero counts): do NOT claim
    //     "scanning" and do NOT assert "0 threats / clean" from a t=0 reading.
    //     Report the scanner as active and say the completed-scan history is not
    //     exposed by the VPS API. Scanner-active is mapped separately from a real
    //     in-progress scan.
    const SCAN_ACTIVE_MS = 10 * 60 * 1000; // a real in-progress scan starts within minutes
    const now = Date.now();
    const started = mw.scanStartedAt;
    const ended = mw.scanEndedAt;
    const elapsed = started ? now - started.getTime() : null;
    const realProgress = ended == null && scanned > 0 && elapsed != null && elapsed >= 0 && elapsed <= SCAN_ACTIVE_MS;

    if (ended) {
      // Case 1: a real completed scan.
      const took =
        started && ended.getTime() >= started.getTime()
          ? ` · took ${fmtDuration(ended.getTime() - started.getTime())}`
          : "";
      const scannedTxt = mw.scannedFiles != null ? `${mw.scannedFiles} scanned` : "scanned count not reported";
      const threatTxt = mw.threats != null ? `${threats} threats` : "threats not reported";
      malware = {
        status: threats > 0 ? "threats" : "clean",
        tone: threats > 0 ? "red" : "green",
        l1: `${scannedTxt} · ${threatTxt}`,
        l2: `last scan ended ${ago(ended)}${took} · auto-removal off (by config)`,
      };
    } else if (realProgress) {
      // Case 2: a real in-progress scan reporting partial progress.
      malware = {
        status: "scanning",
        tone: "green",
        l1: `${scanned} scanned so far`,
        l2: `scanning, started ${ago(started as Date)} · auto-removal off (by config)`,
      };
    } else {
      // Case 3: the perpetual t=0 reading. Honest scanner-active state; the last
      // completed scan is only in hPanel, not in this endpoint.
      malware = {
        status: "active",
        tone: "green",
        l1: "scanner active",
        l2: "last completed scan in hPanel, not exposed by the vps api",
      };
    }
  } else {
    // TODO: wire when the Monarx agent is installed and the monarx endpoint
    // returns scan data. The API has no auto-removal field.
    malware = {
      status: "placeholder",
      tone: "amber",
      l1: "monarx scanner not reporting",
      l2: hostingerConfigured() ? "no scan data from api" : "hostinger token not set",
    };
  }

  // Firewall. Network firewall state from the API; the host UFW posture is the
  // known configured state, labeled as such (a host agent can make it live later).
  let firewall: CellData;
  if (host?.firewall) {
    const f = host.firewall;
    firewall = {
      status: f.active ? "active" : "unsynced",
      tone: f.active ? "green" : "amber",
      l1: "deny inbound · 80 / 443 open",
      l2: `ssh via tailscale · ufw configured · net fw ${f.rules ?? "?"} rules (incl. default drop)`,
    };
  } else {
    firewall = {
      status: hostingerConfigured() ? "host only" : "not wired",
      tone: "amber",
      l1: "deny inbound · 80 / 443 open",
      l2: "ssh via tailscale · ufw configured · net fw not wired",
    };
  }

  // Backups. Three honest, separate signals, never conflated:
  //   l1  - Hostinger VPS restore points and the inferred cadence (or the honest
  //         "no vps backups" line).
  //   l2  - the estate's OWN off-box DB backup: its last successful backup time
  //         and the restore-test state (pending / verified / failed).
  //   headline - reflects the strongest real signal. When a successful off-box
  //         backup exists it leads (verified / restore-test FAILED / off-box), so
  //         the tile never reads a flat "none" while a real off-box backup exists;
  //         with no off-box backup it falls back to the honest VPS cadence state.

  // The VPS line and its standalone state.
  let vpsLine: string;
  let vpsStatus: string;
  let vpsTone: Tone;
  if (host?.backups && host.backups.count > 0) {
    const b = host.backups;
    const ch = b.cadenceHours;
    vpsStatus = ch == null ? "backups" : ch <= 26 ? "daily" : "weekly";
    vpsTone = vpsStatus === "daily" ? "green" : "amber";
    const cadence = ch == null ? "" : ch <= 26 ? "daily" : `every ~${Math.round(ch / 24)}d`;
    vpsLine = `${b.count} restore points${cadence ? ` · ${cadence}` : ""} · last ${b.lastAt ? ago(b.lastAt) : "unknown"}`;
  } else {
    vpsStatus = "none";
    vpsTone = "amber";
    vpsLine = host?.backups ? "no vps backups" : hostingerConfigured() ? "vps backups: none" : "vps backups: not wired";
  }

  // The off-box DB backup line and the headline it drives.
  let backups: CellData;
  if (offBackup.lastBackupAt) {
    const v = offBackup.verify;
    let restoreTest: string;
    let status: string;
    let tone: Tone;
    if (v && v.status === "verified") {
      restoreTest = `restore-tested ${ago(v.verifiedAt)}`;
      status = "verified";
      tone = "green";
    } else if (v && v.status === "failed") {
      // GENUINE failure only: the restore ran and the backup did not come back.
      restoreTest = "restore-test FAILED";
      status = "restore-test FAILED";
      tone = "red";
    } else if (v && v.couldNotRun) {
      // A real backup exists but the restore-test could NOT run: honest-undetermined, never a false FAILED.
      restoreTest = "restore-test unverified (could not run)";
      status = "restore-test unverified";
      tone = "amber";
    } else {
      // A real backup exists but no restore-test has run yet.
      restoreTest = "restore-test pending";
      status = "off-box";
      tone = "amber";
    }
    backups = {
      status,
      tone,
      l1: vpsLine,
      l2: `db off-box: last backup ${ago(offBackup.lastBackupAt)} · ${restoreTest}`,
    };
  } else {
    // Genuinely no successful off-box DB backup: the headline reflects the VPS
    // state honestly, and l2 says so plainly.
    backups = {
      status: vpsStatus,
      tone: vpsTone,
      l1: vpsLine,
      l2: "db off-box: none",
    };
  }

  // Snapshots. Single snapshot per VPS in the Hostinger model.
  let snapshots: CellData;
  if (host?.snapshot?.exists) {
    snapshots = {
      status: "1 point",
      tone: "green",
      l1: "1 restore point",
      l2: host.snapshot.createdAt ? `snapshot ${ago(host.snapshot.createdAt)}` : "snapshot present",
    };
  } else {
    snapshots = {
      status: "none",
      tone: "amber",
      l1: "0 restore points",
      l2: host ? "take a baseline snapshot" : hostingerConfigured() ? "snapshot: none" : "hostinger token not set",
    };
  }

  return {
    services,
    metrics,
    header: { line: headerLine, source: (host?.vm ? "hostinger" : "placeholder") as Source },
    malware,
    firewall,
    backups,
    snapshots,
  };
}

// ---- Estate host linking -----------------------------------------------------
// A site served from our own Hostinger VPS shares the estate's host posture
// (firewall, malware, backups, snapshots). We detect that by matching the site's
// resolved IPv4 against the estate VPS public IPv4. Real signals only: the IPs
// come from the live VM record (with a known fallback) and from real DNS, or from
// the IP a posture scan already captured. Sites that do not match keep the honest
// "host agent required" state.

// The estate VPS public IPv4 set: live from the VM record, an optional env
// override, and the known fallback. Cached transitively via getHostingerData.
export async function getEstatePublicIps(): Promise<string[]> {
  const ips = new Set<string>();
  const host = await getHostingerData();
  for (const ip of host?.vm?.ipv4 ?? []) if (ip) ips.add(ip);
  if (process.env.ESTATE_PUBLIC_IP) ips.add(process.env.ESTATE_PUBLIC_IP.trim());
  if (ESTATE_FALLBACK_IPV4) ips.add(ESTATE_FALLBACK_IPV4);
  return [...ips];
}

// Short-lived in-process DNS cache so repeated renders do not re-resolve.
const dnsCache = new Map<string, { at: number; ips: string[] }>();
const DNS_TTL_MS = 5 * 60 * 1000;

async function resolveHostIps(host: string): Promise<string[]> {
  const cached = dnsCache.get(host);
  if (cached && Date.now() - cached.at < DNS_TTL_MS) return cached.ips;
  let ips: string[] = [];
  try {
    ips = await dns.resolve4(host);
  } catch {
    ips = [];
  }
  dnsCache.set(host, { at: Date.now(), ips });
  return ips;
}

export type SiteHostLink = { siteId: string; host: string | null; ip: string | null; onEstate: boolean; assigned: boolean };

// Resolve which of the given sites are served from the estate VPS. A manual host
// assignment (`assetIsEstate`) always wins, because IP matching fails for sites
// behind a proxy or CDN. Otherwise `eventIp` (the IP a posture scan already
// captured, preferred) or a live DNS resolve is matched against the estate IPs.
// Null safe and never throws.
export async function linkSitesToEstate(
  sites: { id: string; host: string | null; eventIp?: string | null; assetIsEstate?: boolean }[]
): Promise<Map<string, SiteHostLink>> {
  const estateIps = new Set(await getEstatePublicIps());
  const out = new Map<string, SiteHostLink>();
  for (const s of sites) {
    const assigned = s.assetIsEstate === true;
    let ip: string | null = s.eventIp ?? null;
    let onEstate = assigned || (ip != null && estateIps.has(ip));
    if (!onEstate && s.host && estateIps.size > 0) {
      const resolved = await resolveHostIps(s.host);
      const match = resolved.find((x) => estateIps.has(x));
      onEstate = match != null;
      ip = match ?? resolved[0] ?? ip;
    }
    out.set(s.id, { siteId: s.id, host: s.host, ip, onEstate, assigned });
  }
  return out;
}

// Single source of truth for which sites are served from the estate host. The
// finding engine (to clear host-unverified findings only for genuinely linked
// sites), the Layer 2 panel, and the report all read from here, so the host story
// is identical everywhere: a finding clears iff the panel shows a linked host.
export async function resolveEstateHostLinks(orgId: string): Promise<Map<string, SiteHostLink>> {
  const [sites, events] = await Promise.all([
    prisma.site.findMany({ where: { orgId }, include: { domain: true, asset: true } }),
    prisma.event.findMany({
      where: { orgId, source: "site-posture", type: "posture.checked" },
      orderBy: { createdAt: "desc" },
      select: { entityId: true, payload: true },
    }),
  ]);
  const eventIp = new Map<string, string | null>();
  for (const e of events) {
    if (eventIp.has(e.entityId)) continue;
    const p = e.payload as Record<string, unknown> | null;
    eventIp.set(e.entityId, p && typeof p.ip === "string" ? (p.ip as string) : null);
  }
  return linkSitesToEstate(
    sites.map((s) => ({
      id: s.id,
      host: s.domain?.name?.split(":")[0].trim().toLowerCase() ?? null,
      eventIp: eventIp.get(s.id) ?? null,
      assetIsEstate: isEstateHostAsset(s.asset),
    }))
  );
}

// The ids of the sites genuinely linked to the estate host, from the single
// source above. Passed to reconcileFindings so the host-unverified finding is
// only ever cleared for a site that is really linked.
export async function estateHostedSiteIds(orgId: string): Promise<string[]> {
  const links = await resolveEstateHostLinks(orgId);
  return [...links.values()].filter((l) => l.onEstate).map((l) => l.siteId);
}

// The single estate-host Asset, marked so a site can be assigned to it directly
// when IP matching cannot prove the link (proxy or CDN in front of the VPS).
// Find-or-create, idempotent. The marker lives in the Asset.status field.
const ESTATE_HOST_MARK = "estate-host";

export function isEstateHostAsset(asset: { status?: string | null } | null | undefined): boolean {
  return asset?.status === ESTATE_HOST_MARK;
}

export async function getOrCreateEstateHostAsset(orgId: string) {
  const existing = await prisma.asset.findFirst({ where: { orgId, status: ESTATE_HOST_MARK } });
  if (existing) return existing;
  const ips = await getEstatePublicIps();
  return prisma.asset.create({
    data: {
      orgId,
      name: "Estate host · Hostinger VPS",
      kind: "server",
      provider: "hostinger",
      ipv4: ips[0] ?? null,
      status: ESTATE_HOST_MARK,
    },
  });
}

// Region and uptime for the top bar meta strip, from the same cached Hostinger
// data. Falls back to env and a labeled value.
export async function getMetaStrip(): Promise<{ region: string; uptime: string }> {
  const host = await getHostingerData();
  return {
    region: host?.region || process.env.PLATFORM_REGION || "not wired",
    uptime:
      host?.metrics?.uptimeSeconds != null
        ? fmtUptime(host.metrics.uptimeSeconds)
        : "online",
  };
}
