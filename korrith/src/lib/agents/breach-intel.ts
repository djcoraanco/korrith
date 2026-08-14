import type { BreachHit, BreachIntelProvider } from "@/lib/agents/breach-exposure";

/*
 * Real breach-intel provider behind the existing injectable interface (used by breach-exposure and
 * breach-data-validation). VENDOR-AGNOSTIC with DeHashed as the default starter; LeakRadar and SpyCloud
 * are drop-in swaps behind the same adapter shape. Config-gated by the vendor API key and DISABLED BY
 * DEFAULT: with no key it reads honest-unavailable (never a fabricated "no exposed credentials" clean).
 *
 * SECRET DISCIPLINE (unchanged, load-bearing): a hit carries the plaintext ONLY transiently on BreachHit.
 * secret; breach-exposure fingerprints it (sha256) and stores ONLY the fingerprint plus metadata, never the
 * secret; breach-data-validation receives the plaintext transiently for the single gated attempt and never
 * persists it. Only the client's OWN contracted asset identifiers (domains / email-domains) are sent to the
 * vendor, never other client data.
 *
 * GO-LIVE GATE (operator + counsel + DPA; documented here, never bypassed in code): this capability stays
 * honest-unavailable until an operator, AFTER counsel review, (1) signs the vendor terms, (2) adds the
 * vendor to Korrith's subprocessor list, (3) discloses it in the client DPA, and (4) wires the API key at
 * the deploy boundary (BREACH_INTEL_API_KEY). The code is ready; enabling it is a deliberate deploy
 * decision, NOT a code change. Nothing here silently queries a live breach feed: without the key the
 * provider is the honest-unavailable no-op.
 */

export type BreachVendor = "dehashed" | "leakradar" | "spycloud";
export type BreachIntelConfig = { vendor: BreachVendor; apiKey: string; endpoint?: string; timeoutMs?: number };

const DEFAULT_TIMEOUT_MS = 15_000;

// A vendor adapter: builds the request (sending ONLY asset identifiers) and normalizes the vendor's
// response into BreachHit[], carrying the secret transiently. Swapping vendors is changing this entry.
type VendorAdapter = {
  defaultEndpoint: string;
  buildRequest: (assets: string[], apiKey: string, endpoint: string) => { url: string; init: RequestInit };
  normalize: (raw: string, assets: Set<string>) => BreachHit[];
};

// Classify a source database/name into breach vs stealer-log (an infostealer log is fresher and worse).
function sourceTypeOf(dbName: string): "breach" | "stealer" {
  return /stealer|infostealer|redline|raccoon|vidar|lumma|stealc|logs?\b/i.test(dbName) ? "stealer" : "breach";
}

// Resolve the email/username's domain to one of the queried assets (exact or sub-domain), or "" (drop).
function assetForDomain(domain: string, assets: Set<string>): string {
  const d = domain.trim().toLowerCase();
  if (!d) return "";
  if (assets.has(d)) return d;
  for (const a of assets) if (d === a || d.endsWith(`.${a}`)) return a;
  return "";
}

const VENDORS: Record<BreachVendor, VendorAdapter> = {
  // DeHashed v2 search: query by the client's own asset domains; the password is the transient secret.
  dehashed: {
    defaultEndpoint: "https://api.dehashed.com",
    buildRequest: (assets, apiKey, endpoint) => ({
      url: `${endpoint}/v2/search`,
      init: { method: "POST", headers: { "DeHashed-Api-Key": apiKey, "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ query: assets.map((a) => `domain:${a}`).join(" OR "), page: 1 }) },
    }),
    normalize: (raw, assets) => {
      let data: { entries?: Array<Record<string, unknown>> };
      try { data = JSON.parse(raw); } catch { return []; }
      const out: BreachHit[] = [];
      for (const e of data.entries ?? []) {
        const email = String(e.email ?? "");
        const domain = email.includes("@") ? email.split("@")[1] : "";
        const asset = assetForDomain(domain, assets);
        if (!asset) continue;
        const db = String(e.database_name ?? "");
        const sourceType = sourceTypeOf(db);
        const secret = typeof e.password === "string" && e.password.length > 0 ? e.password : undefined;
        out.push({ asset, exposureType: sourceType === "stealer" ? "stealer-log" : "credential", sourceType, secret, count: 1 });
      }
      return out;
    },
  },
  // LeakRadar: drop-in adapter (same normalize contract). Reads results[].{email,password,source,date}.
  leakradar: {
    defaultEndpoint: "https://api.leakradar.io",
    buildRequest: (assets, apiKey, endpoint) => ({
      url: `${endpoint}/v1/search?domains=${encodeURIComponent(assets.join(","))}`,
      init: { method: "GET", headers: { authorization: `Bearer ${apiKey}`, accept: "application/json" } },
    }),
    normalize: (raw, assets) => {
      let data: { results?: Array<Record<string, unknown>> };
      try { data = JSON.parse(raw); } catch { return []; }
      const out: BreachHit[] = [];
      for (const r of data.results ?? []) {
        const email = String(r.email ?? "");
        const asset = assetForDomain(email.includes("@") ? email.split("@")[1] : "", assets);
        if (!asset) continue;
        const sourceType = sourceTypeOf(String(r.source ?? ""));
        const secret = typeof r.password === "string" && r.password.length > 0 ? r.password : undefined;
        out.push({ asset, exposureType: sourceType === "stealer" ? "stealer-log" : "credential", sourceType, secret, breachDate: typeof r.date === "string" ? r.date : undefined, count: 1 });
      }
      return out;
    },
  },
  // SpyCloud: drop-in adapter. Reads results[].{email,password_plaintext,source_id,spycloud_publish_date}.
  spycloud: {
    defaultEndpoint: "https://api.spycloud.io",
    buildRequest: (assets, apiKey, endpoint) => ({
      url: `${endpoint}/enterprise-v2/breach/data/watchlist?domains=${encodeURIComponent(assets.join(","))}`,
      init: { method: "GET", headers: { "x-api-key": apiKey, accept: "application/json" } },
    }),
    normalize: (raw, assets) => {
      let data: { results?: Array<Record<string, unknown>> };
      try { data = JSON.parse(raw); } catch { return []; }
      const out: BreachHit[] = [];
      for (const r of data.results ?? []) {
        const email = String(r.email ?? "");
        const asset = assetForDomain(email.includes("@") ? email.split("@")[1] : "", assets);
        if (!asset) continue;
        const sourceType = String(r.severity ?? "").length || r.source_id ? sourceTypeOf(String(r.source_id ?? "")) : "breach";
        const secret = typeof r.password_plaintext === "string" && r.password_plaintext.length > 0 ? r.password_plaintext : undefined;
        out.push({ asset, exposureType: sourceType === "stealer" ? "stealer-log" : "credential", sourceType, secret, breachDate: typeof r.spycloud_publish_date === "string" ? r.spycloud_publish_date : undefined, count: 1 });
      }
      return out;
    },
  },
};

export const BREACH_VENDORS = Object.keys(VENDORS) as BreachVendor[];

// Build the real provider for a vendor. Sends ONLY the client's own asset identifiers; THROWS on an HTTP
// error or timeout so breach-exposure reads honest-stale, never a fabricated clean.
export function makeBreachIntelProvider(cfg: BreachIntelConfig): BreachIntelProvider {
  const adapter = VENDORS[cfg.vendor];
  if (!adapter) throw new Error(`unknown breach-intel vendor: ${cfg.vendor}`);
  const endpoint = (cfg.endpoint?.trim() || adapter.defaultEndpoint).replace(/\/+$/, "");
  const timeoutMs = cfg.timeoutMs && cfg.timeoutMs > 0 ? cfg.timeoutMs : DEFAULT_TIMEOUT_MS;
  return {
    id: `breach:${cfg.vendor}`,
    configured: true,
    query: async (assets) => {
      if (assets.length === 0) return [];
      const { url, init } = adapter.buildRequest(assets, cfg.apiKey, endpoint);
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) throw new Error(`${cfg.vendor} breach-intel returned HTTP ${res.status}`);
      return adapter.normalize(await res.text(), new Set(assets.map((a) => a.trim().toLowerCase())));
    },
  };
}

// Config-gated: enabled ONLY when BREACH_INTEL_API_KEY is set at the deploy boundary (after the GO-LIVE
// GATE above). DISABLED by default. The vendor defaults to DeHashed; BREACH_INTEL_VENDOR/ENDPOINT/TIMEOUT_MS
// override. This reader does NOT itself fall back to the no-op; breach-exposure owns the no-op default so
// there is no import cycle.
export function isBreachIntelConfigured(): boolean {
  return typeof process.env.BREACH_INTEL_API_KEY === "string" && process.env.BREACH_INTEL_API_KEY.trim().length > 0;
}
export function breachIntelConfigFromEnv(): BreachIntelConfig | null {
  if (!isBreachIntelConfigured()) return null;
  const vendor = (process.env.BREACH_INTEL_VENDOR?.trim() as BreachVendor) || "dehashed";
  return {
    vendor: BREACH_VENDORS.includes(vendor) ? vendor : "dehashed",
    apiKey: process.env.BREACH_INTEL_API_KEY!.trim(),
    endpoint: process.env.BREACH_INTEL_ENDPOINT?.trim() || undefined,
    timeoutMs: Number(process.env.BREACH_INTEL_TIMEOUT_MS) > 0 ? Number(process.env.BREACH_INTEL_TIMEOUT_MS) : undefined,
  };
}
