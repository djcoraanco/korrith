// Korrith host metrics agent. A tiny read-only endpoint that runs on the VPS and
// reports true host cpu, memory and disk from the system. It reads only; it
// never changes anything. Intended to be reached only over Tailscale and never
// exposed publicly: bind it to the Tailscale interface (or firewall the port to
// the tailnet) and set an optional bearer token.
//
// Run on the VPS (for example as a systemd service):
//   METRICS_AGENT_TOKEN=... METRICS_AGENT_HOST=<tailscale-ip> node scripts/metrics-agent.mjs
//
// The app reads it server-side via METRICS_AGENT_URL (and METRICS_AGENT_TOKEN).
//
// Env: METRICS_AGENT_PORT (default 9101), METRICS_AGENT_HOST (default 0.0.0.0;
// set to the Tailscale IP to bind only there), METRICS_AGENT_TOKEN (optional).

import http from "node:http";
import os from "node:os";
import { readFile, statfs } from "node:fs/promises";

const PORT = Number(process.env.METRICS_AGENT_PORT || 9101);
const HOST = process.env.METRICS_AGENT_HOST || "0.0.0.0";
const TOKEN = process.env.METRICS_AGENT_TOKEN || "";

const GB = 1024 ** 3;

async function cpuSample() {
  const line = (await readFile("/proc/stat", "utf8")).split("\n")[0];
  const parts = line.trim().split(/\s+/).slice(1).map(Number); // user nice system idle iowait irq softirq steal ...
  const idle = parts[3] + (parts[4] || 0);
  const total = parts.reduce((a, b) => a + b, 0);
  return { idle, total };
}

async function cpuPct() {
  const a = await cpuSample();
  await new Promise((r) => setTimeout(r, 200));
  const b = await cpuSample();
  const totalDelta = b.total - a.total;
  const idleDelta = b.idle - a.idle;
  if (totalDelta <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((1 - idleDelta / totalDelta) * 100)));
}

async function memory() {
  const info = await readFile("/proc/meminfo", "utf8");
  const get = (k) => {
    const m = info.match(new RegExp(`^${k}:\\s+(\\d+)\\s+kB`, "m"));
    return m ? Number(m[1]) * 1024 : null; // bytes
  };
  const total = get("MemTotal");
  const avail = get("MemAvailable") ?? get("MemFree");
  if (!total || avail == null) return null;
  const used = total - avail;
  return { usedGb: used / GB, totalGb: total / GB, pct: Math.round((used / total) * 100) };
}

async function disk() {
  try {
    const s = await statfs("/");
    const total = s.blocks * s.bsize;
    const free = s.bfree * s.bsize;
    const used = total - free;
    return { usedGb: used / GB, totalGb: total / GB, pct: Math.round((used / total) * 100) };
  } catch {
    return null;
  }
}

async function collect() {
  const [cpu, mem, dsk] = await Promise.all([cpuPct(), memory(), disk()]);
  return {
    cpu: { pct: cpu },
    memory: mem ?? { pct: null },
    disk: dsk ?? { pct: null },
    uptimeSeconds: Math.round(os.uptime()),
    at: new Date().toISOString(),
  };
}

http
  .createServer(async (req, res) => {
    if (TOKEN) {
      const auth = req.headers.authorization || "";
      if (auth !== `Bearer ${TOKEN}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
    }
    if (req.method !== "GET") {
      res.writeHead(405);
      res.end();
      return;
    }
    try {
      const body = await collect();
      res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(body));
    } catch (e) {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: e && e.message ? e.message : "metrics failed" }));
    }
  })
  .listen(PORT, HOST, () => console.log(`metrics agent listening on ${HOST}:${PORT}`));
