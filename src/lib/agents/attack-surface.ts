import net from "node:net";

import type { Graded } from "@/lib/agents/dns-checks";

/*
 * Attack-surface checks for the site-posture agent: passive subdomain discovery
 * from certificate-transparency logs (crt.sh) and a LIGHT common-ports check.
 *
 * Authorization guardrail: the port check is active, so it runs ONLY on hosts the
 * operator has explicitly registered to monitor (a Domain row on one of their
 * Sites) or on our own estate infrastructure. The agent is only ever invoked for
 * such hosts; probeAttackSurface additionally takes allowPortScan and refuses the
 * port check when it is not set, so an arbitrary domain is never scanned. The
 * subdomain discovery is fully passive (it reads public CT logs, it does not
 * touch the target) and so carries no such restriction. The port check is light:
 * six well-known ports, a plain TCP connect (no banners, no payloads), a short
 * timeout, run once per scan.
 */

const COMMON_PORTS: { port: number; service: string; risk: "info" | "watch" | "high" }[] = [
  { port: 80, service: "http", risk: "info" },
  { port: 443, service: "https", risk: "info" },
  { port: 22, service: "ssh", risk: "watch" },
  { port: 21, service: "ftp", risk: "high" },
  { port: 3306, service: "mysql", risk: "high" },
  { port: 5432, service: "postgres", risk: "high" },
];

export type PortStatus = "open" | "closed" | "unreachable";
export type PortResult = { port: number; service: string; risk: "info" | "watch" | "high"; status: PortStatus };

export type AttackEvidence = {
  subdomains: { checked: boolean; source: string; names: string[]; reason: string | null };
  ports: { checked: boolean; results: PortResult[] };
};

// A plain TCP connect. open = handshake completed; closed = the host actively
// refused (reachable, port shut); unreachable = timeout / no route / DNS fail, so
// we cannot tell, and must not report it as "closed".
function tcpProbe(host: string, port: number, timeoutMs = 2500): Promise<PortStatus> {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    let done = false;
    const finish = (v: PortStatus) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(v);
    };
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => finish("open"));
    sock.once("timeout", () => finish("unreachable"));
    sock.once("error", (e: NodeJS.ErrnoException) => {
      finish(e.code === "ECONNREFUSED" || e.code === "ECONNRESET" ? "closed" : "unreachable");
    });
  });
}

// Pure: turn certspotter issuances into a unique, sorted subdomain list.
export function parseCertspotterNames(rows: { dns_names?: string[] }[], domain: string): string[] {
  const set = new Set<string>();
  const suffix = `.${domain.toLowerCase()}`;
  for (const r of rows) {
    for (const raw of r.dns_names ?? []) {
      const name = String(raw).trim().toLowerCase().replace(/^\*\./, "");
      if (name && name !== domain.toLowerCase() && name.endsWith(suffix)) set.add(name);
    }
  }
  return [...set].sort().slice(0, 100);
}

// Classify a fetch error into a short, honest reason.
function failReason(prefix: string, e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  if (/timeout|abort|timed out|TimeoutError/i.test(msg)) return `${prefix} timeout`;
  if (/enotfound|eai_again|getaddrinfo|dns/i.test(msg)) return `${prefix} DNS failed`;
  if (/econnrefused|econnreset|network|fetch failed|socket/i.test(msg)) return `${prefix} unreachable`;
  return `${prefix} error: ${msg.slice(0, 50)}`;
}

// Passive subdomain discovery from certificate transparency. crt.sh is frequently
// overloaded, so we try it (with one retry on timeout) and then FALL BACK to the
// Certspotter issuances API, a separate CT source on a different host. The first
// source that answers wins, and `source` records which one. The honest
// "unreachable/timeout" reason is kept only when ALL sources fail.
export type SubResult = { checked: boolean; names: string[]; reason: string | null; source: string | null };

async function crtsh(domain: string): Promise<{ names: string[] } | { reason: string }> {
  const base = process.env.CRTSH_URL || "https://crt.sh";
  const url = `${base}/?q=${encodeURIComponent("%." + domain)}&output=json`;
  const once = async () => {
    const res = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(15000), cache: "no-store" });
    if (!res.ok) throw new Error(`http ${res.status}`);
    const rows = (await res.json()) as { name_value?: string }[];
    return parseCrtNames(rows, domain);
  };
  try {
    return { names: await once() };
  } catch (e1) {
    // One retry: crt.sh often answers the second time after a cold timeout.
    if (/timeout|abort|TimeoutError/i.test(String(e1 instanceof Error ? e1.message : e1))) {
      try {
        return { names: await once() };
      } catch (e2) {
        return { reason: failReason("crt.sh", e2) };
      }
    }
    return { reason: failReason("crt.sh", e1) };
  }
}

async function certspotter(domain: string): Promise<{ names: string[] } | { reason: string }> {
  const base = process.env.CERTSPOTTER_URL || "https://api.certspotter.com";
  const url = `${base}/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`;
  try {
    const res = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(12000), cache: "no-store" });
    // 429 = rate limited (still "answered"); treat as a real reason.
    if (!res.ok) return { reason: `certspotter http ${res.status}` };
    const rows = (await res.json()) as { dns_names?: string[] }[];
    return { names: parseCertspotterNames(rows, domain) };
  } catch (e) {
    return { reason: failReason("certspotter", e) };
  }
}

export async function discoverSubdomains(domain: string): Promise<SubResult> {
  const reasons: string[] = [];
  for (const [name, fn] of [["crt.sh", crtsh] as const, ["certspotter", certspotter] as const]) {
    const r = await fn(domain);
    if ("names" in r) return { checked: true, names: r.names, reason: null, source: name };
    reasons.push(r.reason);
  }
  // Every source failed: honest combined reason, no fabricated subdomains.
  return { checked: false, names: [], reason: reasons.join("; "), source: null };
}

// Pure: turn crt.sh rows into a unique, sorted list of real subdomains of the
// domain (wildcards normalized, the apex itself excluded). Capped for display.
export function parseCrtNames(rows: { name_value?: string }[], domain: string): string[] {
  const set = new Set<string>();
  const suffix = `.${domain.toLowerCase()}`;
  for (const r of rows) {
    for (const raw of String(r.name_value ?? "").split(/\s+/)) {
      const name = raw.trim().toLowerCase().replace(/^\*\./, "");
      if (name && name !== domain.toLowerCase() && name.endsWith(suffix)) set.add(name);
    }
  }
  return [...set].sort().slice(0, 100);
}

export async function probeAttackSurface(host: string, opts: { allowPortScan: boolean }): Promise<AttackEvidence> {
  const sub = await discoverSubdomains(host);
  let ports: AttackEvidence["ports"];
  if (opts.allowPortScan) {
    // Light: the six ports in parallel (six connects is not aggressive), each a
    // short connect-only probe.
    const results = await Promise.all(
      COMMON_PORTS.map(async (p) => ({ port: p.port, service: p.service, risk: p.risk, status: await tcpProbe(host, p.port) }))
    );
    ports = { checked: true, results };
  } else {
    ports = { checked: false, results: [] };
  }
  return { subdomains: { checked: sub.checked, source: sub.source ?? "CT logs", names: sub.names, reason: sub.reason }, ports };
}

// Pure: grade the attack surface. A high-risk port open (ftp/mysql/postgres) is F;
// ssh exposed is C; only web ports (or none) reachable is A. When the host
// answered no port at all, we cannot grade the port posture and say so honestly
// rather than calling it clean.
export function gradeAttack(ev: AttackEvidence): Graded & { exposed: PortResult[] } {
  const portsChecked = ev.ports.checked;
  const reachable = ev.ports.results.filter((r) => r.status !== "unreachable");
  const open = ev.ports.results.filter((r) => r.status === "open");
  const exposed = open.filter((r) => r.risk !== "info");
  const subPart = ev.subdomains.checked ? `${ev.subdomains.names.length} subdomains` : (ev.subdomains.reason ?? "subdomains not checked");

  if (!portsChecked && !ev.subdomains.checked) {
    return { grade: "?", tone: "sub", state: "not checked", summary: "attack surface not checked", exposed: [] };
  }
  if (portsChecked && reachable.length === 0) {
    // Host did not answer any probed port: do not claim a clean grade.
    return { grade: "?", tone: "sub", state: "ports not reachable", summary: `${subPart} (passive) · ports not reachable`, exposed: [] };
  }
  const high = open.filter((r) => r.risk === "high");
  if (high.length) {
    return { grade: "F", tone: "red", state: "graded", summary: `exposed ${high.map((p) => p.service).join(", ")} · ${subPart}`, exposed };
  }
  const watch = open.filter((r) => r.risk === "watch");
  if (watch.length) {
    return { grade: "C", tone: "amber", state: "graded", summary: `${watch.map((p) => p.service).join(", ")} exposed · ${subPart}`, exposed };
  }
  const web = open.filter((r) => r.risk === "info").map((p) => p.service);
  return { grade: "A", tone: "green", state: "graded", summary: `${web.length ? web.join("/") + " only" : "no common ports open"} · ${subPart}`, exposed: [] };
}
