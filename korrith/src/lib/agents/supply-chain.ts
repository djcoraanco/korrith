import type { Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import type { SupplyChainEvidence } from "@/lib/finding-evidence-schema";
import type { ActiveScope } from "@/lib/profile";

/*
 * Web supply-chain monitor (supply-chain): an OUTSIDE-IN capability for commerce clients,
 * watching for Magecart-class skimming. It fetches each in-scope domain's primary pages
 * and inventories the third-party scripts they load (origin, integrity attribute,
 * async/defer), with attention to payment/checkout pages, and flags honest risk signals:
 * third-party scripts missing Subresource Integrity, scripts from unexpected origins,
 * scripts matching a known-bad list (vendored offline, degrades honestly when absent),
 * and any change in the script set since the last sweep (drift is the Magecart signal).
 *
 * Read-only and PII-free: it reads only the public page markup (the <script> tags), never
 * user data. Findings are client-visible (entityType "site", the client's own domain) and
 * attributed to the owning client via the shared resolver.
 */

export const SUPPLY_CHAIN_AGENT = "supply-chain";
export const SUPPLY_CHAIN_EVENT = "supply-chain.scanned";

type Json = Record<string, unknown>;

export type ScriptRef = {
  src: string;
  origin: string; // the script's origin host, or "inline" for an inline script
  thirdParty: boolean; // origin differs from the page's own host
  integrity: boolean; // a Subresource Integrity attribute is present
  async: boolean;
  defer: boolean;
};

// Pure: inventory the <script src> tags in a page's HTML. Inline scripts are noted but
// carry no third-party origin. Deterministic; no network.
export function parseScripts(html: string, pageHost: string): ScriptRef[] {
  const out: ScriptRef[] = [];
  const host = pageHost.split(":")[0].trim().toLowerCase();
  const re = /<script\b([^>]*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1];
    const srcM = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (!srcM) continue; // inline script: no third-party src to inventory
    const src = srcM[1].trim();
    let origin = "inline";
    try {
      const u = new URL(src, `https://${host}/`);
      origin = u.host.toLowerCase();
    } catch {
      origin = "relative";
    }
    out.push({
      src,
      origin,
      thirdParty: origin !== "relative" && origin !== host,
      integrity: /\bintegrity\s*=\s*["'][^"']+["']/i.test(attrs),
      async: /\basync\b/i.test(attrs),
      defer: /\bdefer\b/i.test(attrs),
    });
  }
  return out;
}

export type SupplyChainSignals = {
  thirdParty: ScriptRef[];
  missingSri: ScriptRef[]; // third-party scripts with no integrity attribute AND not documented-exempt
  exemptSri: ScriptRef[]; // third-party scripts with no integrity that are DOCUMENTED-exempt (framework
  // runtime scripts that cannot carry a repo-added hash, or an operator-documented infrastructure script);
  // surfaced honestly so the readout distinguishes "SRI present" from "exempt, documented", never a
  // fabricated clean and never a bare finding for a script that genuinely cannot carry SRI.
  knownBad: { src: string; origin: string }[]; // matched the known-bad list
  knownBadAvailable: boolean;
  drift: { added: string[]; removed: string[] }; // change in the third-party script set
};

// Is a third-party script DOCUMENTED-exempt from the SRI requirement? Two grounded cases only: (1) a
// framework runtime script (a Next.js /_next/ chunk) that is generated and injected by the framework and
// cannot carry a repo-hand-added hash (Next.js stamps SRI on these itself via experimental.sri, so this is
// the honest fallback for a framework script that still lacks one); (2) an origin or src the operator has
// explicitly documented as exempt via SUPPLYCHAIN_SRI_EXEMPT (e.g. an infrastructure beacon injected by a
// CDN). Never a blanket exemption: an undocumented third-party script is still a real missing-SRI finding.
export function isSriExempt(s: ScriptRef, exempt: Set<string> | null): boolean {
  if (/(^|\/)_next\/(static|[^/]*chunks)\//.test(s.src) || /(^|\/)_next\//.test(s.src)) return true;
  if (!exempt || exempt.size === 0) return false;
  return exempt.has(s.origin) || [...exempt].some((e) => e.length > 0 && (s.origin === e || s.src.includes(e)));
}

// The operator-documented SRI-exempt list, from SUPPLYCHAIN_SRI_EXEMPT (comma-separated origins or src
// substrings). Null/empty by default: only the framework runtime scripts are exempt by default.
export function defaultSriExempt(): Set<string> | null {
  const env = process.env.SUPPLYCHAIN_SRI_EXEMPT;
  if (!env) return null;
  const list = env.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  return list.length ? new Set(list) : null;
}

// Pure: derive the honest risk signals from a script inventory, the known-bad list (when
// available), and the previous third-party script set (for drift). No fabrication: when
// no known-bad list is configured, knownBadAvailable is false and no known-bad is asserted.
export function supplyChainSignals(
  scripts: ScriptRef[],
  opts: { knownBad?: Set<string> | null; previousThirdParty?: string[] | null; sriExempt?: Set<string> | null } = {}
): SupplyChainSignals {
  const exempt = opts.sriExempt ?? null;
  const thirdParty = scripts.filter((s) => s.thirdParty);
  // A third-party script without an integrity attribute is a real missing-SRI finding UNLESS it is
  // documented-exempt (a framework runtime script, or an operator-documented infrastructure script).
  const noIntegrity = thirdParty.filter((s) => !s.integrity);
  const missingSri = noIntegrity.filter((s) => !isSriExempt(s, exempt));
  const exemptSri = noIntegrity.filter((s) => isSriExempt(s, exempt));
  const knownBadAvailable = opts.knownBad != null;
  const knownBad = knownBadAvailable
    ? thirdParty.filter((s) => opts.knownBad!.has(s.origin) || opts.knownBad!.has(s.src)).map((s) => ({ src: s.src, origin: s.origin }))
    : [];
  const current = [...new Set(thirdParty.map((s) => s.src))].sort();
  let drift = { added: [] as string[], removed: [] as string[] };
  if (opts.previousThirdParty != null) {
    const prev = new Set(opts.previousThirdParty);
    const cur = new Set(current);
    drift = {
      added: current.filter((s) => !prev.has(s)),
      removed: opts.previousThirdParty.filter((s) => !cur.has(s)),
    };
  }
  return { thirdParty, missingSri, exemptSri, knownBad, knownBadAvailable, drift };
}

export type SupplyChainSiteStatus = "found" | "clean" | "unavailable" | "not-applicable";

// The default offline known-bad list (origins associated with known skimmer
// infrastructure). Configurable via SUPPLYCHAIN_KNOWN_BAD (comma-separated). Degrades to
// null (not available) only when explicitly disabled; the small vendored list is the
// honest default.
function defaultKnownBad(): Set<string> | null {
  const env = process.env.SUPPLYCHAIN_KNOWN_BAD;
  if (env === "off") return null;
  const vendored = ["cdn-megazord.com", "magento-analytics.com", "google-anaiytics.com", "jquery-cdn.su"];
  const extra = env ? env.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : [];
  return new Set([...vendored, ...extra]);
}

export type SupplyChainScanDeps = {
  fetchPage?: (url: string) => Promise<string | null>;
  knownBad?: Set<string> | null;
  // The documented SRI-exempt set (origins/src substrings). Undefined uses the env default; null disables.
  sriExempt?: Set<string> | null;
};

async function fetchPageDefault(url: string): Promise<string | null> {
  try {
    const res = await fetch(url, { headers: { accept: "text/html", "user-agent": "korrith-supply-chain/1.0" }, signal: AbortSignal.timeout(8000), redirect: "follow" });
    if (!res.ok) return null;
    return (await res.text()).slice(0, 800_000);
  } catch {
    return null;
  }
}

// Scan one site's primary pages for its third-party script inventory and raise findings.
export async function runSupplyChainForSite(orgId: string, site: { id: string; host: string }, deps: SupplyChainScanDeps = {}): Promise<{ status: SupplyChainSiteStatus }> {
  const fetchPage = deps.fetchPage ?? fetchPageDefault;
  const knownBad = deps.knownBad !== undefined ? deps.knownBad : defaultKnownBad();
  const host = site.host.split(":")[0].trim().toLowerCase();
  // Primary pages: the homepage and the common checkout/payment paths where present.
  const paths = ["/", "/checkout", "/cart", "/payment"];
  const pages: { path: string; scripts: ScriptRef[] }[] = [];
  let anyFetched = false;
  for (const path of paths) {
    const html = await fetchPage(`https://${host}${path}`);
    if (html == null) continue;
    anyFetched = true;
    pages.push({ path, scripts: parseScripts(html, host) });
  }

  if (!anyFetched) {
    await recordSupplyChainFindings(orgId, site.id, host, { status: "unavailable" });
    return { status: "unavailable" };
  }

  // Consolidate the third-party scripts across the fetched pages.
  const allScripts = pages.flatMap((p) => p.scripts);
  const prev = await previousThirdParty(orgId, site.id);
  const sig = supplyChainSignals(allScripts, { knownBad, previousThirdParty: prev, sriExempt: deps.sriExempt !== undefined ? deps.sriExempt : defaultSriExempt() });

  // A documented-exempt script never raises a bare missing-SRI finding (it is accounted for, not a
  // fabricated clean); only a real, non-exempt missing-SRI script or a known-bad/drift signal is a finding.
  const flagged = sig.missingSri.length + sig.knownBad.length;
  const status: SupplyChainSiteStatus = sig.thirdParty.length === 0 ? "not-applicable" : flagged > 0 || sig.knownBad.length > 0 || (prev != null && (sig.drift.added.length > 0 || sig.drift.removed.length > 0)) ? "found" : "clean";

  await recordSupplyChainFindings(orgId, site.id, host, {
    status,
    thirdParty: sig.thirdParty.map((s) => s.src),
    missingSri: sig.missingSri.map((s) => ({ src: s.src, origin: s.origin })),
    exemptSri: sig.exemptSri.map((s) => ({ src: s.src, origin: s.origin })),
    knownBad: sig.knownBad,
    knownBadAvailable: sig.knownBadAvailable,
    drift: sig.drift,
  });
  return { status };
}

async function previousThirdParty(orgId: string, siteId: string): Promise<string[] | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: SUPPLY_CHAIN_AGENT, type: SUPPLY_CHAIN_EVENT, entityType: "site", entityId: siteId },
    orderBy: { createdAt: "desc" },
    select: { payload: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Json;
  return Array.isArray(p.thirdParty) ? (p.thirdParty as string[]) : null;
}

type RecordPayload = {
  status: SupplyChainSiteStatus;
  thirdParty?: string[];
  missingSri?: { src: string; origin: string }[];
  exemptSri?: { src: string; origin: string }[];
  knownBad?: { src: string; origin: string }[];
  knownBadAvailable?: boolean;
  drift?: { added: string[]; removed: string[] };
};

async function recordSupplyChainFindings(orgId: string, siteId: string, host: string, payload: RecordPayload): Promise<void> {
  // A concrete, fully-defined payload (no undefined) so it is valid JSON for the event. exemptSri is
  // surfaced honestly so the readout reads "M with SRI, K exempt (documented), N missing" and never a
  // fabricated clean.
  const evPayload = {
    domain: host,
    status: payload.status,
    thirdParty: payload.thirdParty ?? [],
    missingSri: payload.missingSri ?? [],
    exemptSri: payload.exemptSri ?? [],
    knownBad: payload.knownBad ?? [],
    knownBadAvailable: payload.knownBadAvailable ?? false,
    drift: payload.drift ?? { added: [], removed: [] },
  };
  const ev = await recordEvent({ orgId, source: SUPPLY_CHAIN_AGENT, type: SUPPLY_CHAIN_EVENT, severity: "info", entityType: "site", entityId: siteId, payload: evPayload });

  const findings = buildSupplyChainFindingInputs(host, payload);

  await reconcileCapabilityFindings(orgId, { sourceAgent: SUPPLY_CHAIN_AGENT, entityType: "site", entityId: siteId }, { scanRan: payload.status !== "unavailable", findings, scanEventId: ev.id });
}

// Build the capability findings from the supply-chain signals. Pure and exported so the exact
// text AND the structured evidence are unit-testable without a live scan (Stage 1-4 pattern).
// S4 Stage 5: each finding shape (known-bad, drift, missing-SRI) ALSO-writes its matching
// SupplyChainEvidence variant (a superset of what the S2 supply-chain extractor parses). The
// title/recommendation text is UNCHANGED (byte-for-byte); no clean() is needed (controlled
// strings, no dashes). An empty payload produces no findings, so there is no coverage finding to
// exclude. Absent lists are honest-empty [] (drift with no removals carries removed: []).
export function buildSupplyChainFindingInputs(host: string, payload: RecordPayload): CapabilityFindingInput[] {
  const findings: CapabilityFindingInput[] = [];
  const missing = payload.missingSri ?? [];
  const bad = payload.knownBad ?? [];
  const drift = payload.drift ?? { added: [], removed: [] };
  const asJson = (e: SupplyChainEvidence) => e as unknown as Prisma.InputJsonValue;
  if (bad.length > 0) {
    findings.push({
      title: `${host} loads a known-bad third-party script: ${bad[0].origin}`.slice(0, 200),
      severity: "high",
      recommendation: `Remove the script from ${bad.map((b) => b.origin).join(", ")} immediately and audit the page for injected skimmer code, then rotate any payment-page credentials. This origin matches a known-compromised list.`,
      evidence: asJson({ type: "supplychain", shape: "known-bad", origins: bad.map((b) => b.origin) }),
    });
  }
  if (drift.added.length > 0) {
    findings.push({
      title: `${host} third-party script set changed since the last sweep (${drift.added.length} new)`.slice(0, 200),
      severity: "medium",
      recommendation: `Review the newly added third-party script(s): ${drift.added.slice(0, 4).join(", ")}. A change in the loaded script set on a payment-bearing page is the Magecart signal; confirm the change was intended and pin it with Subresource Integrity.`,
      evidence: asJson({ type: "supplychain", shape: "drift", added: drift.added, removed: drift.removed }),
    });
  }
  if (missing.length > 0) {
    findings.push({
      title: `${host} has ${missing.length} third-party script(s) without Subresource Integrity`.slice(0, 200),
      severity: "low",
      recommendation: `Add a Subresource Integrity (integrity=) attribute to the third-party script(s) from ${[...new Set(missing.map((m) => m.origin))].slice(0, 4).join(", ")} so a tampered or swapped script is blocked by the browser. This is the cheapest Magecart mitigation.`,
      evidence: asJson({ type: "supplychain", shape: "missing-sri", origins: [...new Set(missing.map((m) => m.origin))], missingSriCount: missing.length }),
    });
  }
  return findings;
}

export async function runSupplyChain(orgId: string, opts: { clientId?: string; fetchPage?: (url: string) => Promise<string | null>; knownBad?: Set<string> | null } = {}): Promise<void> {
  const sites = await prisma.site.findMany({
    where: { orgId, domain: { isNot: null }, ...(opts.clientId ? { clientId: opts.clientId } : {}) },
    select: { id: true, domain: { select: { name: true } } },
  });
  for (const s of sites) {
    if (!s.domain?.name) continue;
    try {
      await runSupplyChainForSite(orgId, { id: s.id, host: s.domain.name }, { fetchPage: opts.fetchPage, knownBad: opts.knownBad });
    } catch {
      // never let one site break the sweep
    }
  }
}

export type SupplyChainScopeState = {
  // "live" when third-party scripts were inventoried on at least one domain; "not-applicable"
  // when domains were read but loaded no third-party scripts; "unavailable" when no domain
  // could be fetched; "available" before any scan.
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  thirdPartyCount: number;
  flaggedCount: number; // missing-SRI + known-bad (exempt-documented scripts are NOT flagged)
  exemptCount: number; // third-party scripts that are documented-exempt from SRI (honest, not a finding)
  knownBadCount: number;
  driftCount: number;
  knownBadAvailable: boolean;
  sites: { domain: string; status: SupplyChainSiteStatus; thirdParty: number; missingSri: number; knownBad: number; drift: number }[];
};

export async function supplyChainForScope(orgId: string, scope: ActiveScope): Promise<SupplyChainScopeState> {
  const empty: SupplyChainScopeState = { state: "available", sitesScanned: 0, thirdPartyCount: 0, flaggedCount: 0, exemptCount: 0, knownBadCount: 0, driftCount: 0, knownBadAvailable: false, sites: [] };
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  if (siteIds.length === 0) return empty;
  const events = await prisma.event.findMany({ where: { orgId, source: SUPPLY_CHAIN_AGENT, type: SUPPLY_CHAIN_EVENT, entityType: "site", entityId: { in: siteIds } }, orderBy: { createdAt: "desc" } });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  if (latest.size === 0) return empty;

  const rows: SupplyChainScopeState["sites"] = [];
  let thirdPartyCount = 0, flaggedCount = 0, exemptCount = 0, knownBadCount = 0, driftCount = 0, liveCount = 0, unavailableCount = 0, knownBadAvailable = false;
  for (const ev of latest.values()) {
    const p = (ev.payload ?? {}) as Json;
    const status = (p.status === "found" || p.status === "clean" || p.status === "not-applicable" || p.status === "unavailable" ? p.status : "unavailable") as SupplyChainSiteStatus;
    const tp = Array.isArray(p.thirdParty) ? (p.thirdParty as string[]).length : 0;
    const ms = Array.isArray(p.missingSri) ? (p.missingSri as unknown[]).length : 0;
    const ex = Array.isArray(p.exemptSri) ? (p.exemptSri as unknown[]).length : 0;
    const kb = Array.isArray(p.knownBad) ? (p.knownBad as unknown[]).length : 0;
    const driftObj = p.drift && typeof p.drift === "object" ? (p.drift as Json) : null;
    const drift = driftObj ? ((driftObj.added as unknown[] | undefined)?.length ?? 0) + ((driftObj.removed as unknown[] | undefined)?.length ?? 0) : 0;
    if (status !== "unavailable" && status !== "not-applicable") liveCount++;
    if (status === "unavailable") unavailableCount++;
    if (p.knownBadAvailable === true) knownBadAvailable = true;
    thirdPartyCount += tp; flaggedCount += ms + kb; exemptCount += ex; knownBadCount += kb; driftCount += drift;
    rows.push({ domain: typeof p.domain === "string" ? p.domain : "", status, thirdParty: tp, missingSri: ms, knownBad: kb, drift });
  }
  const state: SupplyChainScopeState["state"] = thirdPartyCount > 0 || liveCount > 0 ? "live" : unavailableCount === latest.size ? "unavailable" : "not-applicable";
  return { state, sitesScanned: latest.size, thirdPartyCount, flaggedCount, exemptCount, knownBadCount, driftCount, knownBadAvailable, sites: rows.sort((a, b) => a.domain.localeCompare(b.domain)) };
}
