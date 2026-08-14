/*
 * Server side Hostinger VPS API client. Imported only by server code. Reads HOSTINGER_API_TOKEN and pulls live
 * facts for this VPS. Every call fails soft: on a missing token or any error the
 * caller falls back to a clearly labeled placeholder, and the page never crashes.
 * Nothing is fabricated. Results are cached in memory for ~60s so the dashboard
 * does not hammer the API.
 *
 * Endpoints and field names follow the current Hostinger VPS API (api-php-sdk):
 *   GET /api/vps/v1/virtual-machines
 *   GET /api/vps/v1/virtual-machines/{id}/metrics
 *   GET /api/vps/v1/virtual-machines/{id}/backups
 *   GET /api/vps/v1/virtual-machines/{id}/snapshot
 *   GET /api/vps/v1/virtual-machines/{id}/monarx        (Monarx malware scanner)
 *   GET /api/vps/v1/firewall
 *   GET /api/vps/v1/data-centers
 */

const BASE = process.env.HOSTINGER_API_BASE || "https://developers.hostinger.com";

// This VPS is identified by hostname or IPv4 when more than one VM is returned.
const VM_HOSTNAME = "srv1751527";
const VM_IPV4 = "2.25.201.203";

// Known estate VPS public IPv4, used as a last-resort fallback for host linking
// when the live VM record cannot be read. The live addresses from the API are
// always preferred (HostingerData.vm.ipv4).
export const ESTATE_FALLBACK_IPV4 = VM_IPV4;

const TTL_MS = 60_000;

// The Monarx endpoint is cached for several minutes on its own, longer than the
// rest of the VPS data. Two reasons: completed-scan history is not in this
// endpoint so its reading barely changes, and we avoid hitting it on every page
// load in case a read re-triggers the perpetual just-started scan reading.
const MONARX_TTL_MS = 5 * 60_000;
const MONARX_ERR_TTL_MS = 60_000;

type Json = Record<string, unknown>;

let cache: { expires: number; data: HostingerData | null } | null = null;
let inflight: Promise<HostingerData | null> | null = null;
let monarxCache: { expires: number; raw: Json | null } | null = null;

async function api<T = Json>(path: string): Promise<T> {
  const token = process.env.HOSTINGER_API_TOKEN;
  if (!token) throw new Error("no token");
  const res = await fetch(`${BASE}${path}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal: AbortSignal.timeout(5000),
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`${path} -> ${res.status}`);
  return (await res.json()) as T;
}

// Hostinger list endpoints wrap items in { data: [...] }. Some return a bare
// array. Normalize both.
function list(payload: unknown): Json[] {
  if (Array.isArray(payload)) return payload as Json[];
  if (payload && typeof payload === "object" && Array.isArray((payload as Json).data)) {
    return (payload as { data: Json[] }).data;
  }
  return [];
}

function num(v: unknown): number | null {
  const n = typeof v === "string" ? Number(v) : typeof v === "number" ? v : NaN;
  return Number.isFinite(n) ? n : null;
}

// The PHP SDK names fields in camelCase, but the wire JSON is snake_case. Read
// whichever the API returns for the compound field names.
function pick(obj: Json, ...keys: string[]): unknown {
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

// Latest measurement from a metrics resource: { unit, usage: { ts: value } }.
function latestMetric(resource: unknown): { value: number; unit: string } | null {
  if (!resource || typeof resource !== "object") return null;
  const unit = String((resource as Json).unit ?? "");
  const usage = (resource as Json).usage;
  let value: number | null = null;
  if (usage && typeof usage === "object" && !Array.isArray(usage)) {
    const keys = Object.keys(usage as Json).sort();
    const lastKey = keys[keys.length - 1];
    if (lastKey != null) value = num((usage as Json)[lastKey]);
  } else if (Array.isArray(usage) && usage.length) {
    const last = usage[usage.length - 1];
    value = num((last as Json)?.value ?? last);
  }
  return value == null ? null : { value, unit };
}

export type HostingerMetric = { value: number; unit: string } | null;

export type HostingerData = {
  vm: {
    hostname: string;
    plan: string;
    state: string;
    cpus: number | null;
    memoryMb: number | null;
    diskMb: number | null;
    bandwidthMb: number | null;
    dataCenterId: number | null;
    ipv4: string[];
  } | null;
  metrics: {
    cpu: HostingerMetric;
    ram: HostingerMetric;
    disk: HostingerMetric;
    incoming: HostingerMetric;
    outgoing: HostingerMetric;
    uptimeSeconds: number | null;
  } | null;
  region: string | null;
  backups: { count: number; lastAt: Date | null; cadenceHours: number | null } | null;
  snapshot: { exists: boolean; createdAt: Date | null } | null;
  firewall: { active: boolean; name: string | null; rules: number | null } | null;
  malware:
    | {
        scannedFiles: number | null;
        threats: number | null;
        scanStartedAt: Date | null;
        scanEndedAt: Date | null;
      }
    | null;
};

async function pickVm(): Promise<Json | null> {
  const vms = list(await api("/api/vps/v1/virtual-machines"));
  if (vms.length === 0) return null;
  if (vms.length === 1) return vms[0];
  const match = vms.find((v) => {
    if (String(v.hostname ?? "") === VM_HOSTNAME) return true;
    const ips = list(v.ipv4).map((ip) => String((ip as Json).address ?? ""));
    return ips.includes(VM_IPV4);
  });
  return match ?? vms[0];
}

async function resolveRegion(dataCenterId: number | null): Promise<string | null> {
  if (dataCenterId == null) return null;
  try {
    const centers = list(await api("/api/vps/v1/data-centers"));
    const dc = centers.find((c) => num(c.id) === dataCenterId);
    if (!dc) return `dc-${dataCenterId}`;
    const city = String(dc.city ?? "").trim();
    const name = String(dc.name ?? "").trim();
    const location = String(dc.location ?? "").trim();
    return (city || name || location || `dc-${dataCenterId}`).toLowerCase();
  } catch {
    return `dc-${dataCenterId}`;
  }
}

// Read the raw Monarx response with its own multi-minute cache, so the endpoint
// is not hit on every page load even as the 60s HostingerData cache refreshes. A
// successful read is held for MONARX_TTL_MS; a failure is held briefly and never
// overwrites a previously good reading.
async function fetchMonarxRaw(vmId: number): Promise<Json | null> {
  const now = Date.now();
  if (monarxCache && monarxCache.expires > now) return monarxCache.raw;
  try {
    const m = (await api(`/api/vps/v1/virtual-machines/${vmId}/monarx`)) as Json;
    monarxCache = { expires: now + MONARX_TTL_MS, raw: m };
    return m;
  } catch {
    // Keep any prior good reading; otherwise hold the miss briefly.
    if (monarxCache?.raw != null) {
      monarxCache = { expires: now + MONARX_ERR_TTL_MS, raw: monarxCache.raw };
      return monarxCache.raw;
    }
    monarxCache = { expires: now + MONARX_ERR_TTL_MS, raw: null };
    return null;
  }
}

async function gather(): Promise<HostingerData | null> {
  if (!process.env.HOSTINGER_API_TOKEN) return null;

  let vmRaw: Json | null = null;
  try {
    vmRaw = await pickVm();
  } catch {
    return null;
  }
  if (!vmRaw) return null;

  const vmId = num(vmRaw.id);
  const vm: HostingerData["vm"] = {
    hostname: String(vmRaw.hostname ?? ""),
    plan: String(vmRaw.plan ?? "vps"),
    state: String(vmRaw.state ?? ""),
    cpus: num(vmRaw.cpus),
    memoryMb: num(vmRaw.memory),
    diskMb: num(vmRaw.disk),
    bandwidthMb: num(pick(vmRaw, "bandwidth", "monthly_traffic")),
    dataCenterId: num(pick(vmRaw, "dataCenterId", "data_center_id")),
    // Real public IPv4 addresses from the VM record. The wire shape is a list of
    // { address, ... }; read either casing and keep only non-empty addresses.
    ipv4: list(vmRaw.ipv4)
      .map((ip) => String(pick(ip as Json, "address", "ip") ?? "").trim())
      .filter((a) => a.length > 0),
  };

  // Each sub-call is independent and fails soft.
  const metricsP = (async () => {
    if (vmId == null) return null;
    try {
      const to = new Date();
      const from = new Date(to.getTime() - 60 * 60 * 1000);
      const qs = `?date_from=${from.toISOString()}&date_to=${to.toISOString()}`;
      const m = (await api(`/api/vps/v1/virtual-machines/${vmId}/metrics${qs}`)) as Json;
      return {
        cpu: latestMetric(pick(m, "cpuUsage", "cpu_usage")),
        ram: latestMetric(pick(m, "ramUsage", "ram_usage")),
        disk: latestMetric(pick(m, "diskSpace", "disk_space")),
        incoming: latestMetric(pick(m, "incomingTraffic", "incoming_traffic")),
        outgoing: latestMetric(pick(m, "outgoingTraffic", "outgoing_traffic")),
        uptimeSeconds: latestMetric(m.uptime)?.value ?? null,
      };
    } catch {
      return null;
    }
  })();

  const backupsP = (async () => {
    if (vmId == null) return null;
    try {
      const items = list(await api(`/api/vps/v1/virtual-machines/${vmId}/backups`));
      const dates = items
        .map((b) => (b.createdAt ? new Date(String(b.createdAt)) : null))
        .filter((d): d is Date => d != null && !Number.isNaN(d.getTime()))
        .sort((a, b) => b.getTime() - a.getTime());
      const cadenceHours =
        dates.length >= 2 ? Math.round((dates[0].getTime() - dates[1].getTime()) / 3600000) : null;
      return { count: items.length, lastAt: dates[0] ?? null, cadenceHours };
    } catch {
      return null;
    }
  })();

  const snapshotP = (async () => {
    if (vmId == null) return null;
    try {
      const s = (await api(`/api/vps/v1/virtual-machines/${vmId}/snapshot`)) as Json;
      const data = (s.data ?? s) as Json;
      // The wire JSON is snake_case (created_at); read either casing so the
      // snapshot age renders instead of "snapshot present".
      const createdRaw = pick(data, "createdAt", "created_at");
      const created = createdRaw ? new Date(String(createdRaw)) : null;
      const exists = Boolean(pick(data, "id") ?? createdRaw);
      return { exists, createdAt: created && !Number.isNaN(created.getTime()) ? created : null };
    } catch {
      // 404 means no snapshot exists, which is a real answer, not an error.
      return { exists: false, createdAt: null };
    }
  })();

  const firewallP = (async () => {
    try {
      const fws = list(await api("/api/vps/v1/firewall"));
      if (fws.length === 0) return { active: false, name: null, rules: null };
      // The wire JSON is snake_case (is_synced), but the PHP SDK names it
      // isSynced. Read either, or the synced firewall is never detected and the
      // panel reads "unsynced" with the wrong firewall's rule count.
      const synced = (f: Json) => pick(f, "isSynced", "is_synced") === true;
      const ruleCount = (f: Json) => {
        const r = pick(f, "rules");
        if (Array.isArray(r)) return r.length;
        return num(pick(f, "rulesCount", "rules_count", "ruleCount", "rule_count"));
      };
      // Prefer the synced firewall as the effective network firewall.
      const fw = fws.find(synced) ?? fws[0];
      const explicit = ruleCount(fw);
      // Hostinger returns the explicit rules; an active firewall also enforces an
      // implicit default-drop on unmatched traffic (shown as "Drop Any/Any" in
      // hPanel). Count it so the total matches what hPanel shows.
      const rules = explicit == null ? null : explicit + 1;
      return {
        active: synced(fw),
        name: String(fw.name ?? ""),
        rules,
      };
    } catch {
      return null;
    }
  })();

  const malwareP = (async () => {
    if (vmId == null) return null;
    try {
      const m = await fetchMonarxRaw(vmId);
      if (m == null) return null;
      const data = (m.data ?? m) as Json;
      // The VPSV1MalwareMetricsResource model exposes scannedFiles, records,
      // malicious, compromised, scanStartedAt and scanEndedAt. The PHP SDK names
      // them in camelCase, but the wire JSON is snake_case, so read either. Some
      // shapes also nest the metrics under a scan object; search both.
      const scan =
        data.scan && typeof data.scan === "object" && !Array.isArray(data.scan)
          ? (data.scan as Json)
          : null;
      const first = (...keys: string[]) => {
        for (const k of keys) {
          if (data[k] !== undefined && data[k] !== null) return data[k];
          if (scan && scan[k] !== undefined && scan[k] !== null) return scan[k];
        }
        return undefined;
      };
      const parseDate = (v: unknown): Date | null => {
        if (!v) return null;
        const d = new Date(String(v));
        return Number.isNaN(d.getTime()) ? null : d;
      };
      // hPanel reports the records count as "files scanned"; the scannedFiles
      // delta for the latest run is often 0. Surface the larger real counter so
      // the cell matches hPanel, and never invent a number. Tolerate alternates.
      const scannedFilesRaw = num(first("scannedFiles", "scanned_files", "files_scanned", "filesScanned"));
      const records = num(first("records", "total", "total_files", "totalFiles"));
      const counts = [scannedFilesRaw, records].filter((n): n is number => n != null);
      const scannedFiles = counts.length ? Math.max(...counts) : null;
      const malicious = num(first("malicious", "malicious_files"));
      const compromised = num(first("compromised", "compromised_files"));
      const threats = malicious != null || compromised != null ? (malicious ?? 0) + (compromised ?? 0) : null;
      // Read only the real scan timestamps. Observed behavior of this endpoint
      // (confirmed via the owner /diag dump): it returns a perpetual just-started
      // scan, scan_started_at ~= now with scan_ended_at null and all counts 0, on
      // every call, and it does NOT expose the last completed scan that hPanel
      // shows. The cell handles that honestly (scanner active, history not
      // exposed) and keeps the scan_ended_at path for if the API ever returns one.
      // TODO: completed-scan history is not in this endpoint. Check for a separate
      // Hostinger scan-history endpoint to surface the real last scan (files,
      // threats, ended time) later.
      const scanEndedAt = parseDate(first("scanEndedAt", "scan_ended_at"));
      const scanStartedAt = parseDate(first("scanStartedAt", "scan_started_at"));

      // Report only when the API actually returned something.
      if (scannedFiles == null && threats == null && scanStartedAt == null && scanEndedAt == null) return null;
      return { scannedFiles, threats, scanStartedAt, scanEndedAt };
    } catch {
      // No Monarx agent installed -> no data. Honest placeholder upstream.
      return null;
    }
  })();

  const [metrics, backups, snapshot, firewall, malware] = await Promise.all([
    metricsP,
    backupsP,
    snapshotP,
    firewallP,
    malwareP,
  ]);

  const region = await resolveRegion(vm.dataCenterId);

  return { vm, metrics, region, backups, snapshot, firewall, malware };
}

// Cached, deduplicated accessor. The cache is in-process (module scope) with a
// short TTL, so it never survives a restart and refreshes on its own within a
// minute. Pass { force: true } to bypass and re-read immediately. Never throws.
export async function getHostingerData(opts?: { force?: boolean }): Promise<HostingerData | null> {
  const now = Date.now();
  if (!opts?.force && cache && cache.expires > now) return cache.data;
  if (!opts?.force && inflight) return inflight;
  const run = gather()
    .catch(() => null)
    .then((data) => {
      cache = { expires: Date.now() + TTL_MS, data };
      if (inflight === run) inflight = null;
      return data;
    });
  inflight = run;
  return run;
}

// Clear the in-process cache so the next read is fresh. Used by the owner
// refresh control on the dashboard.
export function clearHostingerCache(): void {
  cache = null;
  inflight = null;
  monarxCache = null;
}

// ---- Temporary owner-only diagnostic --------------------------------------
// Returns the raw Monarx (malware) response verbatim so the owner can read the
// exact field names and structure (last-scan end, scanned count, threats, and
// whether there are separate in-progress vs last-completed objects). Secrets are
// redacted. Remove once the mapping is confirmed.

function redactSecrets(value: unknown): unknown {
  const secretKey = /token|secret|password|authorization|api[_-]?key|bearer|credential|private/i;
  const walk = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        out[k] = secretKey.test(k) ? "[redacted]" : walk(val);
      }
      return out;
    }
    return v;
  };
  return walk(value);
}

export type RawMonarx = {
  configured: boolean;
  vmId: number | null;
  fetchedAt: string;
  ok: boolean;
  data: unknown;
  error: string | null;
};

export async function getRawMonarx(): Promise<RawMonarx> {
  const fetchedAt = new Date().toISOString();
  if (!process.env.HOSTINGER_API_TOKEN) {
    return { configured: false, vmId: null, fetchedAt, ok: false, data: null, error: "HOSTINGER_API_TOKEN not set" };
  }
  const vm = await pickVm().catch(() => null);
  const vmId = vm ? num(vm.id) : null;
  if (vmId == null) {
    return { configured: true, vmId: null, fetchedAt, ok: false, data: null, error: "no vm id resolved" };
  }
  try {
    const m = await api(`/api/vps/v1/virtual-machines/${vmId}/monarx`);
    return { configured: true, vmId, fetchedAt, ok: true, data: redactSecrets(m), error: null };
  } catch (e) {
    return { configured: true, vmId, fetchedAt, ok: false, data: null, error: e instanceof Error ? e.message : String(e) };
  }
}

export function hostingerConfigured(): boolean {
  return Boolean(process.env.HOSTINGER_API_TOKEN);
}
