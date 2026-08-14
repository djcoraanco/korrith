import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import type { TelemetryProvider } from "@/lib/agents/exploited-now";

/*
 * VulnCheck Community KEV provider: a broader exploited-in-the-wild signal than the CISA KEV catalog,
 * wired behind the existing injectable live-exploitation-telemetry interface that exploited-now consumes,
 * and feeding VulnCheck's ransomware attribution (knownRansomwareCampaignUse) into the ransomware-readiness
 * anchoring and the CIRCIA 24-hour ransom-payment clock ALONGSIDE the CISA KEV signal (never replacing it).
 *
 * SUBPROCESSOR (LIGHT): going live sends ONLY CVE and service identifiers to VulnCheck, never any client
 * name, domain, finding text or other client data. It is config-gated by the VulnCheck API token and reads
 * HONEST-UNAVAILABLE when the token is absent (the default), so the gate and any local render stay
 * hermetic. The VulnCheck community tier carries commercial-use terms: enabling it is an operator decision
 * after counsel confirmation (sign the terms, note VulnCheck on the subprocessor list). The code is ready;
 * enablement is a deploy decision. Reprioritization and readiness ONLY: it moves no posture score and no
 * severity, exactly like CISA KEV and EPSS.
 */

export const VULNCHECK_DEFAULT_ENDPOINT = "https://api.vulncheck.com/v3/index/vulncheck-kev";
export const VULNCHECK_DEFAULT_TIMEOUT_MS = 12_000;

// A VulnCheck KEV hit for a CVE: whether VulnCheck reports active exploitation, and whether it is tied to
// a known ransomware campaign (the broader-than-CISA attribution).
export type VulnCheckHit = { reportedExploitation: boolean; knownRansomware: boolean };

export type VulnCheckProvider = {
  id: string;
  configured: boolean;
  // Look up a set of CVE ids (only CVE ids leave the boundary). THROWS on an outage/timeout so callers can
  // read honest-unavailable, never a fabricated exploited/clean.
  lookup: (cveIds: string[]) => Promise<Map<string, VulnCheckHit>>;
};

export const noopVulnCheckProvider: VulnCheckProvider = {
  id: "none",
  configured: false,
  lookup: async () => { throw new Error("no VulnCheck source configured"); },
};

// Parse the VulnCheck KEV API response into per-CVE hits. Defensive: tolerates cve as an array or string,
// reads knownRansomwareCampaignUse ("Known") and vulncheck_reported_exploitation (a non-empty list means
// reported). Returns null when the payload is not the expected shape.
export function parseVulnCheckResponse(raw: string): Map<string, VulnCheckHit> | null {
  let data: { data?: Array<Record<string, unknown>> };
  try { data = JSON.parse(raw); } catch { return null; }
  if (!data || !Array.isArray(data.data)) return null;
  const out = new Map<string, VulnCheckHit>();
  for (const item of data.data) {
    const rawCve = (item as Record<string, unknown>).cve;
    const cves = Array.isArray(rawCve) ? rawCve.map(String) : typeof rawCve === "string" ? [rawCve] : [];
    const knownRansomware = /^known$/i.test(String((item as Record<string, unknown>).knownRansomwareCampaignUse ?? "").trim());
    const rep = (item as Record<string, unknown>).vulncheck_reported_exploitation;
    const reportedExploitation = Array.isArray(rep) ? rep.length > 0 : Boolean(rep);
    for (const c of cves) {
      const cve = c.toUpperCase();
      const prev = out.get(cve);
      out.set(cve, { reportedExploitation: reportedExploitation || prev?.reportedExploitation || false, knownRansomware: knownRansomware || prev?.knownRansomware || false });
    }
  }
  return out;
}

// A ready-to-wire real provider built from a token + endpoint + timeout. Only CVE ids are sent.
export function makeVulnCheckProvider(token: string, endpoint: string, timeoutMs: number): VulnCheckProvider {
  return {
    id: "vulncheck",
    configured: true,
    lookup: async (cveIds) => {
      if (cveIds.length === 0) return new Map();
      // Only CVE ids leave the boundary; never a client name, domain or finding detail.
      const url = `${endpoint}?cve=${encodeURIComponent(cveIds.join(","))}`;
      const res = await fetch(url, { headers: { accept: "application/json", authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) throw new Error(`VulnCheck KEV returned HTTP ${res.status}`);
      const parsed = parseVulnCheckResponse(await res.text());
      if (!parsed) throw new Error("VulnCheck KEV was not the expected shape");
      return parsed;
    },
  };
}

// Config-gated: VulnCheck is enabled ONLY when VULNCHECK_API_TOKEN is set at the deploy boundary. Disabled
// by default (no token) so the capability reads honest-unavailable and the gate stays hermetic. The
// commercial-use terms are an operator/counsel confirmation before enabling; the code is ready.
export function isVulnCheckConfigured(): boolean {
  return typeof process.env.VULNCHECK_API_TOKEN === "string" && process.env.VULNCHECK_API_TOKEN.trim().length > 0;
}
export function vulnCheckProviderFromEnv(): VulnCheckProvider {
  if (!isVulnCheckConfigured()) return noopVulnCheckProvider;
  const token = process.env.VULNCHECK_API_TOKEN!.trim();
  const endpoint = (process.env.VULNCHECK_ENDPOINT?.trim() || VULNCHECK_DEFAULT_ENDPOINT);
  const timeoutMs = Number(process.env.VULNCHECK_TIMEOUT_MS) > 0 ? Number(process.env.VULNCHECK_TIMEOUT_MS) : VULNCHECK_DEFAULT_TIMEOUT_MS;
  return makeVulnCheckProvider(token, endpoint, timeoutMs);
}

// The live-exploitation-telemetry provider exploited-now consumes, backed by VulnCheck when wired. Its
// boolean query reports VulnCheck's reported-exploitation set (broadening exploited-now beyond CISA KEV).
// Honest-unavailable (throws) when no token, so the default repo/gate state is never a fabricated signal.
// Adapt a VulnCheck provider to the telemetry interface: the boolean query reports VulnCheck's reported-
// exploitation set. An unconfigured provider yields the honest-unavailable telemetry provider (throws).
export function telemetryFromVulnCheck(p: VulnCheckProvider): TelemetryProvider {
  if (!p.configured) return { id: "none", configured: false, query: async () => { throw new Error("no live-exploitation-telemetry source configured"); } };
  return {
    id: "vulncheck",
    configured: true,
    query: async (cveIds) => {
      const hits = await p.lookup(cveIds);
      return new Map([...hits].map(([cve, hit]) => [cve, hit.reportedExploitation]));
    },
  };
}
export function telemetryProviderFromEnv(): TelemetryProvider {
  return telemetryFromVulnCheck(vulnCheckProviderFromEnv());
}

const CVE_RE = /CVE-\d{4}-\d{4,7}/i;

// The scope's open findings whose CVE VulnCheck flags as known-ransomware-campaign use. Config-gated:
// returns an EMPTY set when VulnCheck is not wired (honest-unavailable, never a fabricated attribution) or
// on an outage. Only CVE ids are sent. Feeds the CIRCIA 24h ransom clock and the ransomware-readiness
// anchoring ALONGSIDE the CISA KEV ransomware flag. Injectable provider for tests.
export async function vulnCheckRansomwareFindingIds(orgId: string, scope: ActiveScope, opts: { provider?: VulnCheckProvider; now?: Date } = {}): Promise<Set<string>> {
  const provider = opts.provider ?? vulnCheckProviderFromEnv();
  if (!provider.configured) return new Set();
  const base = { orgId, status: { in: ["open", "acknowledged"] as ("open" | "acknowledged")[] } };
  const rows = scope.kind === "client"
    ? await prisma.insight.findMany({ where: { ...base, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id) } }] }, select: { id: true, title: true, recommendation: true } })
    : await prisma.insight.findMany({ where: base, select: { id: true, title: true, recommendation: true } });
  const cveByFinding = new Map<string, string>();
  for (const r of rows) {
    const m = CVE_RE.exec(`${r.title} ${r.recommendation ?? ""}`);
    if (m) cveByFinding.set(r.id, m[0].toUpperCase());
  }
  const cves = [...new Set([...cveByFinding.values()])];
  if (cves.length === 0) return new Set();
  let hits: Map<string, VulnCheckHit>;
  try { hits = await provider.lookup(cves); }
  catch { return new Set(); } // honest-unavailable on outage, never a fabricated ransomware attribution
  const out = new Set<string>();
  for (const [findingId, cve] of cveByFinding) if (hits.get(cve)?.knownRansomware) out.add(findingId);
  return out;
}
