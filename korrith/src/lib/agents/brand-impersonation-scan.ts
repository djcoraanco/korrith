import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { isDomainScannable } from "@/lib/domain-verify";
import { rdapProviderFromEnv, type RdapProvider } from "@/lib/agents/rdap";
import { emitAlert, type DispatchFn } from "@/lib/alerts";
import { runPool, withTimeout } from "@/lib/concurrency";
import type { ActiveScope } from "@/lib/profile";
import { impersonationHttpProbeEnabled, detectsCredentialForm, foldLifecycle, killChainStates, peakStageOf, type HttpProbeStatus, type ImpersonationLifecycle, type MailStatus, type ImpersonationStage, type StageState } from "@/lib/agents/impersonation-lifecycle";
import { resolveMx as dnsResolveMx } from "node:dns/promises";

/*
 * Brand-impersonation / typosquat detection (brand-impersonation-scan): detect domains impersonating a
 * client's brand (typosquats, homoglyph and combosquat lookalikes, and active impersonation sites),
 * continuously and outside-in. Candidate generation is FREE and algorithmic (in-repo, no external
 * service); a finding is raised ONLY for a candidate that genuinely resolves, has a certificate in CT, or
 * is registered. A generated-but-nonexistent permutation is NEVER a finding.
 *
 * OBSERVE-ONLY (load-bearing): the optional impersonation/content confirmation fetches a lookalike from
 * the OUTSIDE with a passive GET to read brand similarity; it never logs in or attacks the site.
 *
 * GROUNDING (load-bearing): only a real (resolving / cert-bearing / registered) lookalike is stored or
 * raised. Honest-empty is the common state.
 *
 * SCORE DISCIPLINE (load-bearing): an impersonation or typosquat is an EXTERNAL-threat dimension. It
 * surfaces, alerts and feeds Argus, but does NOT move the client's own-surface posture score (it is an
 * insight, not a graded Layer 1 check), consistent with identity-access and the threat-weighting as
 * separate dimensions.
 */

export const IMPERSONATION_AGENT = "brand-impersonation-scan";
export const IMPERSONATION_EVENT = "brand-impersonation.scanned";

export type ImpersonationTechnique = "omission" | "insertion" | "substitution" | "transposition" | "homoglyph" | "tld-swap" | "combosquat";
export type ImpersonationCandidate = { candidate: string; technique: ImpersonationTechnique };

const ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";
// ASCII homoglyph swaps that stay a valid hostname (no IDN punycode needed). A real homoglyph attack also
// uses IDN; we model the high-signal ASCII set deterministically here and let CT/DNS prove reality.
const HOMOGLYPHS: Record<string, string[]> = { o: ["0"], l: ["1", "i"], i: ["1", "l"], e: ["3"], a: ["4"], s: ["5"], b: ["6"], t: ["7"], g: ["9"], "0": ["o"], "1": ["l"] };
const COMBO_PREFIXES = ["login", "secure", "support", "account", "verify", "mail"];
const COMBO_SUFFIXES = ["login", "secure", "support", "account", "verify", "online", "app"];
const TLD_VARIANTS = ["com", "net", "org", "co", "io", "info", "online", "app", "site", "xyz"];

function splitDomain(domain: string): { sld: string; tld: string } | null {
  const d = domain.trim().toLowerCase().replace(/\.$/, "");
  const dot = d.indexOf(".");
  if (dot <= 0) return null;
  return { sld: d.slice(0, dot), tld: d.slice(dot + 1) };
}

// Pure, free, in-repo lookalike generation. Deterministic and bounded. It NEVER asserts a candidate is
// real; the provider proves reality. The original domain is excluded.
export function generateLookalikes(domain: string, max = 400): ImpersonationCandidate[] {
  const parts = splitDomain(domain);
  if (!parts) return [];
  const { sld, tld } = parts;
  const out: ImpersonationCandidate[] = [];
  const seen = new Set<string>([`${sld}.${tld}`]);
  const add = (cand: string, technique: ImpersonationTechnique) => {
    const c = cand.toLowerCase();
    if (!/^[a-z0-9-]{1,63}\.[a-z0-9.-]{2,}$/.test(c) || seen.has(c)) return;
    seen.add(c);
    out.push({ candidate: c, technique });
  };

  // omission: drop each character of the sld.
  for (let i = 0; i < sld.length; i++) add(`${sld.slice(0, i)}${sld.slice(i + 1)}.${tld}`, "omission");
  // insertion: insert each alnum between positions.
  for (let i = 0; i <= sld.length; i++) for (const ch of ALNUM) add(`${sld.slice(0, i)}${ch}${sld.slice(i)}.${tld}`, "insertion");
  // substitution: replace each character with each alnum.
  for (let i = 0; i < sld.length; i++) for (const ch of ALNUM) if (ch !== sld[i]) add(`${sld.slice(0, i)}${ch}${sld.slice(i + 1)}.${tld}`, "substitution");
  // transposition: swap adjacent characters.
  for (let i = 0; i < sld.length - 1; i++) add(`${sld.slice(0, i)}${sld[i + 1]}${sld[i]}${sld.slice(i + 2)}.${tld}`, "transposition");
  // homoglyph: ASCII lookalike swaps (and the m<->rn pair).
  for (let i = 0; i < sld.length; i++) for (const g of HOMOGLYPHS[sld[i]] ?? []) add(`${sld.slice(0, i)}${g}${sld.slice(i + 1)}.${tld}`, "homoglyph");
  add(`${sld.replace(/m/g, "rn")}.${tld}`, "homoglyph");
  add(`${sld.replace(/rn/g, "m")}.${tld}`, "homoglyph");
  // tld-swap: same sld, common TLDs.
  for (const t of TLD_VARIANTS) if (t !== tld) add(`${sld}.${t}`, "tld-swap");
  // combosquat: brand-affixed lookalikes on the original tld and .com.
  for (const t of [tld, "com"]) {
    for (const p of COMBO_PREFIXES) { add(`${p}-${sld}.${t}`, "combosquat"); add(`${p}${sld}.${t}`, "combosquat"); }
    for (const s of COMBO_SUFFIXES) { add(`${sld}-${s}.${t}`, "combosquat"); add(`${sld}${s}.${t}`, "combosquat"); }
  }

  return out.slice(0, max);
}

// One REAL lookalike confirmed by the provider, with the signals that prove it. registeredAt is the WHOIS
// registration date when the (injectable) domain-intel enrichment is wired (null/honest-unavailable until then).
// Phase 3.1: "mx" (mail-configured lookalike, a weaponization-prep signal read from public DNS, on by
// default) and "credential-form" (a live credential kit observed on the page, only via the OFF-by-default
// HTTP probe) join the kill-chain signal set. The DB column is String[] (no enum), so this is additive.
export type ImpersonationSignal = "dns" | "ct" | "whois" | "content" | "mx" | "credential-form";
export type ImpersonationHit = { candidate: string; signals: ImpersonationSignal[]; registeredAt?: string | null; evidence?: Record<string, unknown>; checkedAt?: string | null };

// The injectable provider that proves which candidates are REAL (DNS resolution + certificate transparency
// are free and real in prod; WHOIS registration-date is the enrichment that wires at deploy). It THROWS on
// an outage so the run records honest-unavailable and keeps the last-good set. Tests inject a fixed stub.
export type ImpersonationProvider = { id: string; check: (candidates: string[]) => Promise<ImpersonationHit[]> };

// ---- Per-candidate TTL cache (mirrors the WPScan quota cache) -----------------------------------------
// A lookalike's existence (DNS) and CT presence change slowly, so each candidate's DNS+CT result is cached
// with a daily TTL: a sweep reuses fresh-enough results and only re-checks expired ones. GLOBAL/public: the
// row is keyed by the candidate domain (a public generated permutation) and stores only the public DNS/CT
// signals plus an as-of timestamp, never a client identifier, so it respects the client boundary.
export type CandidateCacheEntry = { signals: ImpersonationSignal[]; checkedAt: Date };
export type CandidateCacheStore = {
  getMany: (candidates: string[]) => Promise<Map<string, CandidateCacheEntry>>;
  setMany: (entries: { candidate: string; entry: CandidateCacheEntry }[]) => Promise<void>;
};

// A daily refresh is plenty; a lookalike does not appear and disappear minute to minute.
export const CANDIDATE_CACHE_TTL_MS = 24 * 3600_000;
// A tight per-lookup bound so one slow resolver / CT endpoint cannot drag the scan.
export const CANDIDATE_LOOKUP_TIMEOUT_MS = 5_000;

const SIGNAL_SET = new Set<ImpersonationSignal>(["dns", "ct", "whois", "content"]);
function asSignals(v: string[]): ImpersonationSignal[] {
  return v.filter((s): s is ImpersonationSignal => SIGNAL_SET.has(s as ImpersonationSignal));
}

// Bounded concurrency for the per-candidate DNS/CT lookups: polite to the resolvers and the crt.sh endpoint
// (no hammering), configurable at the deploy boundary. The safe default is 8.
export function candidateConcurrency(): number {
  return Math.max(1, Number(process.env.KORRITH_IMPERSONATION_CONCURRENCY) || 8);
}

// The production cache store: a small global (public-data) table keyed by candidate domain.
export function dbCandidateCacheStore(): CandidateCacheStore {
  return {
    getMany: async (candidates) => {
      const out = new Map<string, CandidateCacheEntry>();
      if (candidates.length === 0) return out;
      const rows = await prisma.impersonationCandidateCache.findMany({ where: { candidate: { in: candidates } }, select: { candidate: true, signals: true, checkedAt: true } });
      for (const r of rows) out.set(r.candidate, { signals: asSignals(r.signals), checkedAt: r.checkedAt });
      return out;
    },
    setMany: async (entries) => {
      await Promise.all(entries.map((e) =>
        prisma.impersonationCandidateCache.upsert({
          where: { candidate: e.candidate },
          create: { candidate: e.candidate, signals: e.entry.signals, checkedAt: e.entry.checkedAt },
          update: { signals: e.entry.signals, checkedAt: e.entry.checkedAt },
        }).catch(() => {})
      ));
    },
  };
}

// An ephemeral in-memory store (tests / injected stubs that must not touch the shared cache).
export function inMemoryCandidateCacheStore(): CandidateCacheStore {
  const map = new Map<string, CandidateCacheEntry>();
  return {
    getMany: async (candidates) => {
      const out = new Map<string, CandidateCacheEntry>();
      for (const c of candidates) { const e = map.get(c); if (e) out.set(c, e); }
      return out;
    },
    setMany: async (entries) => { for (const e of entries) map.set(e.candidate, e.entry); },
  };
}

// The real per-candidate DNS resolution and CT presence checks. Injectable so tests run hermetically.
async function defaultResolve(candidate: string): Promise<boolean> {
  const dns = await import("node:dns/promises");
  const a = await dns.resolve(candidate);
  return Array.isArray(a) && a.length > 0;
}
async function defaultCtPresent(candidate: string): Promise<boolean> {
  const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(candidate)}&output=json`, { headers: { accept: "application/json", "user-agent": "korrith-impersonation/1.0" }, signal: AbortSignal.timeout(CANDIDATE_LOOKUP_TIMEOUT_MS) });
  if (!res.ok) return false;
  const rows = (await res.json()) as unknown[];
  return Array.isArray(rows) && rows.length > 0;
}

export type DnsCtProviderDeps = {
  resolve?: (candidate: string) => Promise<boolean>;
  ctPresent?: (candidate: string) => Promise<boolean>;
  store?: CandidateCacheStore;
  concurrency?: number;
  ttlMs?: number;
  perLookupTimeoutMs?: number;
  now?: () => Date;
};

// The DNS + Certificate-Transparency provider. It checks EVERY candidate (nothing skipped), but
//  - serves a candidate from the TTL cache when its last check is fresh enough (honest as-of), and
//  - runs the remaining (expired / never-seen) candidates through a BOUNDED-CONCURRENCY pool, each lookup
//    bounded by a tight timeout, so the scan is latency-parallel and polite instead of sequential.
// GROUNDING UNCHANGED: a candidate is a hit only when it carries a REAL signal; a lookup miss/timeout adds
// no signal (honest-partial), never a fabricated one.
export function makeDnsCtProvider(deps: DnsCtProviderDeps = {}): ImpersonationProvider {
  return {
    id: "dns+ct",
    check: async (candidates) => {
      const store = deps.store ?? dbCandidateCacheStore();
      const now = deps.now ?? (() => new Date());
      const ttlMs = deps.ttlMs ?? CANDIDATE_CACHE_TTL_MS;
      const timeout = deps.perLookupTimeoutMs ?? CANDIDATE_LOOKUP_TIMEOUT_MS;
      const conc = deps.concurrency ?? candidateConcurrency();
      const resolve = deps.resolve ?? defaultResolve;
      const ctPresent = deps.ctPresent ?? defaultCtPresent;

      // 1) Read the cache for every candidate in one query; keep the fresh ones, queue the expired/missing.
      const cached = await store.getMany(candidates);
      const results = new Map<string, CandidateCacheEntry>();
      const toCheck: string[] = [];
      const nowMs = now().getTime();
      for (const c of candidates) {
        const hit = cached.get(c);
        if (hit && nowMs - hit.checkedAt.getTime() < ttlMs) results.set(c, hit); // fresh: reuse (honest as-of)
        else toCheck.push(c);
      }

      // 2) Check the expired/missing candidates through a bounded pool, each lookup tightly timeout-bounded.
      const fresh: { candidate: string; entry: CandidateCacheEntry }[] = [];
      await runPool(toCheck, conc, async (candidate) => {
        const signals: ImpersonationSignal[] = [];
        let dnsOk = false;
        try { dnsOk = await withTimeout(resolve(candidate), timeout, "dns"); } catch { dnsOk = false; }
        if (dnsOk) signals.push("dns");
        try { if (await withTimeout(ctPresent(candidate), timeout, "ct")) signals.push("ct"); } catch { /* honest-partial: a CT miss/timeout never fabricates a signal */ }
        const entry: CandidateCacheEntry = { signals, checkedAt: now() };
        results.set(candidate, entry);
        fresh.push({ candidate, entry });
        return candidate;
      });
      if (fresh.length) await store.setMany(fresh).catch(() => {});

      // 3) Build hits from any candidate carrying a real signal, with its honest as-of timestamp.
      const hits: ImpersonationHit[] = [];
      for (const c of candidates) {
        const r = results.get(c);
        if (r && r.signals.length > 0) hits.push({ candidate: c, signals: r.signals, registeredAt: null, checkedAt: r.checkedAt.toISOString() });
      }
      return hits;
    },
  };
}

// The default provider: DNS + CT with the production DB cache and the safe concurrency/timeout defaults.
// Tests inject a stub provider (bypassing the cache/network) or makeDnsCtProvider with injected lookups.
export const defaultImpersonationProvider: ImpersonationProvider = makeDnsCtProvider();

// Severity from the real signals: a cert in CT or an active content match is the strongest (someone
// provisioned TLS or is actively impersonating); a freshly registered lookalike is bumped up.
export function impersonationSeverity(signals: ImpersonationSignal[], registeredAt: Date | null, now: Date): Severity {
  const fresh = registeredAt ? (now.getTime() - registeredAt.getTime()) / 86_400_000 <= 30 : false;
  if (signals.includes("credential-form")) return "high"; // a live credential kit (the worst)
  if (signals.includes("content")) return "high"; // actively serving the brand's content
  if (signals.includes("ct")) return fresh ? "high" : "medium";
  if (signals.includes("mx")) return fresh ? "high" : "medium"; // mail-configured lookalike (weaponizing prep)
  if (signals.includes("dns")) return fresh ? "high" : "medium";
  if (signals.includes("whois")) return "low";
  return "low";
}

export type ImpersonationDeps = {
  provider?: ImpersonationProvider;
  // Injectable passive fetcher for the OFF-by-default HTTP page probe (content + credential-form). Default
  // does a passive GET. Tests inject a stub (and can record requests to prove the probe honors the flag and
  // is observe-only -- never submits).
  fetchUrl?: (url: string) => Promise<{ status: number; body: string } | null>;
  // Injectable MX resolver for the ON-by-default mail-configuration correlation (a passive public DNS query;
  // a mail-configured lookalike is real phishing-prep infrastructure). Returns the MX hosts, [] for a REAL
  // absence (no MX records), or null when the lookup errored/timed out (unknown, never a fabricated absence).
  // Default uses node:dns. Tests inject a stub.
  resolveMx?: (domain: string) => Promise<string[] | null>;
  // The per-lookup MX timeout bound (ms). Deploy/test knob; defaults to MX_LOOKUP_TIMEOUT_MS. A lookup that
  // exceeds it reads honest-unknown, never a fabricated absence.
  mxTimeoutMs?: number;
  // The overall MX-enrichment budget (ms) across all candidates. Deploy/test knob; defaults to
  // MX_ENRICHMENT_BUDGET_MS. Candidates not reached within the budget read honest-unknown, never fabricated.
  mxEnrichmentBudgetMs?: number;
  // The sweep's per-capability AbortSignal (from the fail-soft pool). When it aborts (the 180 s scope
  // timeout), enrichment stops cooperatively -- no NEW lookup/probe is started, so a hung capability stops
  // leaking instead of running on detached. An aborted candidate reads honest-unknown, never fabricated.
  signal?: AbortSignal;
  // Injectable RDAP domain-intel provider (free, no key). Default is config-gated and honest-unavailable
  // until wired at deploy. It only ENRICHES already-flagged real lookalikes with their registration date
  // and registrar; it never changes what is flagged. Tests inject a stub.
  rdap?: RdapProvider;
  // Injectable alert dispatcher. Default routes a newly detected impersonation domain to the configured
  // delivery channel (a webhook) and is honest-unavailable ("none") when no channel is configured. Tests
  // inject a stub to assert the alert is dispatched (or honestly not). It never moves the posture score.
  dispatch?: DispatchFn;
  now?: Date;
  maxCandidates?: number;
};

async function fetchUrlDefault(url: string) {
  try {
    // A generic user-agent; when routing that hides client/platform identity is required, set a forward
    // proxy at the deploy boundary. This fetch runs only when the HTTP probe flag is explicitly enabled.
    const res = await fetch(url, { headers: { accept: "text/html,*/*", "user-agent": "Mozilla/5.0 (compatible)" }, signal: AbortSignal.timeout(8000), redirect: "follow" });
    return { status: res.status, body: (await res.text()).slice(0, 100_000) };
  } catch {
    return null;
  }
}

// The per-lookup hard bound on a single MX resolution, applied at the enrichment call site so it bounds ANY
// resolver (the default AND an injected one). A lookalike whose authoritative DNS/MX accepts the query but
// never answers (a black-hole resolver) would otherwise hang the lookup indefinitely; the whole capability
// then eats its 180 s scope timeout every sweep (the stuck-sweep root cause). 4 s is generous for a real MX
// answer; a slower/hung one reads honest-unknown (null), never a fabricated absence.
const MX_LOOKUP_TIMEOUT_MS = 4_000;

// The per-candidate enrichment runs in a small bounded pool (polite concurrency against a single client's
// lookalikes) under an overall budget, so many candidates can never serialize into a long tail even with the
// per-lookup bound above. A candidate the budget does not reach reads honest-unknown at persistence (never a
// fabricated result). Both are generous defaults, well under the 180 s capability timeout, and configurable.
const MX_ENRICHMENT_CONCURRENCY = 6;
const MX_ENRICHMENT_BUDGET_MS = 60_000;

// ON by default: a passive public DNS MX lookup. A mail-configured lookalike is being stood up as active
// phishing infrastructure. Honest three-state: MX hosts (confirmed), [] for a REAL absence (NXDOMAIN / no MX
// records), or null when the lookup errored/timed out (unknown, never conflated with a real absence).
async function resolveMxDefault(domain: string): Promise<string[] | null> {
  try {
    return (await dnsResolveMx(domain)).map((r) => r.exchange).filter(Boolean);
  } catch (e) {
    const code = (e as { code?: string } | null)?.code;
    if (code === "ENODATA" || code === "ENOTFOUND") return []; // a real absence: the name exists but has no MX (or does not exist)
    return null; // a resolver error/timeout: unknown, not a fabricated absence
  }
}

export type ImpersonationResult = { ok: boolean; status: "ok" | "empty" | "unavailable"; candidatesChecked: number; hits: number; newCount: number; reason: string };

// The client's brand domains (its verified, scannable domains) to protect.
async function clientBrandDomains(orgId: string, clientId: string): Promise<string[]> {
  const sites = await prisma.site.findMany({ where: { orgId, clientId, domain: { isNot: null } }, select: { domain: true } });
  const out = new Set<string>();
  for (const s of sites) if (s.domain && s.domain.isRoot && isDomainScannable(s.domain)) out.add(s.domain.name.split(":")[0].trim().toLowerCase());
  return [...out];
}

// Scan one client's brand for impersonation/typosquat lookalikes. Grounded: only REAL candidates (proven
// by the provider) become findings. Honest: a provider outage reads unavailable and keeps the last-good
// set. Diffs against the prior set to flag NEW impersonation domains (deduped alert). Records a run log.
export async function scanBrandImpersonation(orgId: string, clientId: string, opts: ImpersonationDeps = {}): Promise<ImpersonationResult> {
  const now = opts.now ?? new Date();
  const provider = opts.provider ?? defaultImpersonationProvider;
  const fetchUrl = opts.fetchUrl ?? fetchUrlDefault;
  const rdap = opts.rdap ?? rdapProviderFromEnv();
  const brands = await clientBrandDomains(orgId, clientId);
  if (brands.length === 0) {
    await prisma.impersonationScanRun.create({ data: { orgId, clientId, status: "empty", candidatesChecked: 0, hitCount: 0, newCount: 0, error: "no verified brand domain to protect" } });
    return { ok: true, status: "empty", candidatesChecked: 0, hits: 0, newCount: 0, reason: "no verified brand domain to protect" };
  }

  // Generate the candidate set for every brand domain, keep which brand each maps to.
  const brandOf = new Map<string, string>();
  const techniqueOf = new Map<string, ImpersonationTechnique>();
  for (const brand of brands) {
    for (const c of generateLookalikes(brand, opts.maxCandidates ?? 400)) {
      if (!brandOf.has(c.candidate)) { brandOf.set(c.candidate, brand); techniqueOf.set(c.candidate, c.technique); }
    }
  }
  const candidates = [...brandOf.keys()];

  let hits: ImpersonationHit[];
  try {
    hits = await provider.check(candidates);
  } catch (e) {
    const reason = `the impersonation provider was unavailable: ${e instanceof Error ? e.message.slice(0, 200) : "check failed"}`;
    await prisma.impersonationScanRun.create({ data: { orgId, clientId, status: "unavailable", candidatesChecked: candidates.length, hitCount: 0, newCount: 0, error: reason } });
    return { ok: false, status: "unavailable", candidatesChecked: candidates.length, hits: 0, newCount: 0, reason };
  }

  // GROUNDING: keep only hits that are a real generated candidate AND carry a real signal.
  const realHits = hits.filter((h) => brandOf.has(h.candidate.toLowerCase()) && h.signals.length > 0);

  // PHASE 3.1 -- OBSERVE-ONLY kill-chain correlation. Per real, resolving lookalike:
  //  - ON by default: a passive public DNS MX lookup (a mail-configured lookalike is real phishing-prep).
  //  - OFF by default: the HTTP page probe (content brand-match + credential-form/kit detection). Fetching
  //    the lookalike's own page is a direct connection to attacker-controlled infrastructure, so it runs
  //    only behind the explicit IMPERSONATION_HTTP_PROBE flag. When off, httpStatus reads "not-probed"
  //    (NEVER "clean"/"absent") -- the chain shows exactly what it checked. It only ever GETs and READs the
  //    returned HTML; it never submits a form or sends a credential.
  const httpEnabled = impersonationHttpProbeEnabled();
  const resolveMx = opts.resolveMx ?? resolveMxDefault;
  const mxTimeoutMs = opts.mxTimeoutMs ?? MX_LOOKUP_TIMEOUT_MS;
  const enrichmentBudgetMs = opts.mxEnrichmentBudgetMs ?? MX_ENRICHMENT_BUDGET_MS;
  const probeByCandidate = new Map<string, { mailStatus: MailStatus; httpProbed: boolean; httpStatus: HttpProbeStatus }>();

  // Enrich each real lookalike in a small BOUNDED pool under an overall budget. Each MX lookup is bounded
  // per-lookup (mxTimeoutMs); the pool keeps concurrency polite; the budget caps total enrichment time. A
  // candidate the budget does not reach stays ABSENT from probeByCandidate and reads honest-unknown at the
  // persistence step below -- never a fabricated result. (Signals on each hit are mutated on its own object,
  // so concurrent enrichment is safe.)
  const enrichOne = async (h: ImpersonationHit): Promise<void> => {
    // Cooperative cancellation: once the sweep's per-capability timeout aborts, start NO new lookup/probe.
    // node:dns has no AbortSignal, so an in-flight lookup cannot be hard-cancelled -- but it is already
    // bounded per-lookup (Part 1), and this stops NEW work from being scheduled (stopping the leak). An
    // aborted candidate reads honest-unknown, never a fabricated result.
    if (opts.signal?.aborted) { probeByCandidate.set(h.candidate.toLowerCase(), { mailStatus: "unknown", httpProbed: false, httpStatus: "not-probed" }); return; }
    if (!h.signals.includes("dns")) { probeByCandidate.set(h.candidate.toLowerCase(), { mailStatus: "unknown", httpProbed: false, httpStatus: "not-probed" }); return; }
    const brand = brandOf.get(h.candidate.toLowerCase())!;
    const brandSld = splitDomain(brand)?.sld ?? brand;

    // ON by default (three-state): confirmed (MX records) vs clear (real absence) vs unknown (lookup error).
    // Bounded per lookup: a hung/black-holing resolver loses the race at mxTimeoutMs and reads honest-unknown
    // (null). A timeout Error is swallowed by .catch -> null -> "unknown", NEVER a fabricated "clear".
    const mx = await withTimeout(resolveMx(h.candidate), mxTimeoutMs, "mx").catch(() => null);
    const mailStatus: MailStatus = mx === null ? "unknown" : mx.length > 0 ? "confirmed" : "clear";
    if (mailStatus === "confirmed" && !h.signals.includes("mx")) h.signals.push("mx");

    let httpStatus: HttpProbeStatus = "not-probed";
    if (httpEnabled) {
      const resp = await fetchUrl(`https://${h.candidate}/`);
      if (!resp || resp.status >= 400) httpStatus = "unreachable";
      else {
        const brandMatch = new RegExp(`\\b${brandSld.replace(/[^a-z0-9]/gi, "")}\\b`, "i").test(resp.body);
        const kit = detectsCredentialForm(resp.body);
        if (brandMatch && !h.signals.includes("content")) h.signals.push("content");
        if (brandMatch && kit && !h.signals.includes("credential-form")) h.signals.push("credential-form");
        httpStatus = brandMatch && kit ? "kit" : brandMatch ? "content" : "clean";
      }
    }
    probeByCandidate.set(h.candidate.toLowerCase(), { mailStatus, httpProbed: httpEnabled, httpStatus });
  };
  try {
    await withTimeout(runPool(realHits, MX_ENRICHMENT_CONCURRENCY, enrichOne), enrichmentBudgetMs, "mx-enrichment");
  } catch {
    // Budget exhausted (or a pool failure): candidates not yet enriched stay ABSENT from probeByCandidate and
    // read honest-unknown at persistence -- never a fabricated clear/confirmed.
  }

  // RDAP enrichment (free, no key; config-gated, honest-unavailable until wired). For each already-flagged
  // real lookalike, add its registration date and registrar. GROUNDING UNCHANGED: it enriches only the hits
  // the provider already proved real; it never flags a new candidate. An RDAP miss/outage is honest-partial
  // (no fabricated date). A freshly registered lookalike then ranks higher-risk via impersonationSeverity.
  if (rdap.configured) {
    for (const h of realHits) {
      const intel = await rdap.lookup(h.candidate);
      if (!intel) continue; // honest-partial: this TLD/domain has no RDAP data; no date added
      if (intel.registeredAt && !h.signals.includes("whois")) h.signals.push("whois");
      if (intel.registeredAt) h.registeredAt = intel.registeredAt;
      h.evidence = { ...(h.evidence ?? {}), rdap: { registeredAt: intel.registeredAt, registrar: intel.registrar, status: intel.status } };
    }
  }

  const priorRows = await prisma.impersonationDomain.findMany({ where: { orgId, clientId }, select: { candidate: true, firstSeenAt: true, evidence: true } });
  const prior = new Set(priorRows.map((d) => d.candidate));
  const priorByCandidate = new Map(priorRows.map((d) => [d.candidate, d]));
  const findings: CapabilityFindingInput[] = [];
  let newCount = 0;
  const newOnes: ImpersonationHit[] = [];
  for (const h of realHits) {
    const candidate = h.candidate.toLowerCase();
    const brand = brandOf.get(candidate)!;
    const technique = techniqueOf.get(candidate)!;
    const registeredAt = h.registeredAt ? new Date(h.registeredAt) : null;
    const severity = impersonationSeverity(h.signals, registeredAt && !Number.isNaN(registeredAt.getTime()) ? registeredAt : null, now);
    const isNew = !prior.has(candidate);
    if (isNew) { newCount++; newOnes.push(h); }
    // PHASE 3.1 -- fold the kill-chain lifecycle (stage + immutable state-change timeline + honest probe
    // status) into the evidence. weaponizedAt/liveAt are set ONCE and never moved; the stage reflects only
    // what THIS pass proves (a not-probed pass never asserts a higher stage than the passive signals support).
    const probe = probeByCandidate.get(candidate) ?? { mailStatus: "unknown" as MailStatus, httpProbed: false, httpStatus: "not-probed" as HttpProbeStatus };
    const priorRow = priorByCandidate.get(candidate);
    const priorLifecycle = (priorRow?.evidence as { lifecycle?: Partial<ImpersonationLifecycle> } | null)?.lifecycle ?? null;
    const firstSeenAtIso = (priorRow?.firstSeenAt ?? now).toISOString();
    const lifecycle = foldLifecycle(priorLifecycle, { signals: h.signals, httpProbed: probe.httpProbed, httpStatus: probe.httpStatus, mailStatus: probe.mailStatus, firstSeenAtIso, nowIso: now.toISOString() });
    // Carry the honest as-of (when the DNS/CT signal was last confirmed, possibly from the TTL cache) on the
    // evidence, so a reused cached result reads as-of and is never presented as freshly confirmed.
    const evidence = { ...(h.evidence ?? {}), asOf: h.checkedAt ?? null, lifecycle } as object;
    await prisma.impersonationDomain.upsert({
      where: { orgId_clientId_candidate: { orgId, clientId, candidate } },
      create: { orgId, clientId, brandDomain: brand, candidate, technique, signals: h.signals, registeredAt: registeredAt && !Number.isNaN(registeredAt.getTime()) ? registeredAt : null, severity, firstSeenAt: now, lastSeenAt: now, evidence },
      update: { lastSeenAt: now, signals: h.signals, severity, registeredAt: registeredAt && !Number.isNaN(registeredAt.getTime()) ? registeredAt : null, evidence },
    });
    const signalText = h.signals.map((s) => (s === "ct" ? "certificate in CT" : s === "dns" ? "resolves in DNS" : s === "content" ? "brand content match" : s === "mx" ? "mail-configured (MX)" : s === "credential-form" ? "live credential form" : "registered")).join(", ");
    const stageText = lifecycle.stage === "live" ? "LIVE credential kit" : lifecycle.stage === "weaponized" ? "weaponized" : "registered";
    const probeNote = lifecycle.httpStatus === "not-probed" ? " The lookalike's own page was not fetched (HTTP probe off), so the weaponized/live stages are unknown-not-probed, never assumed absent." : "";
    findings.push({
      title: `Brand impersonation: ${stageText} lookalike ${candidate} targeting ${brand}`,
      severity,
      recommendation: `${candidate} is a ${technique} lookalike of ${brand} and is REAL (${signalText}); kill-chain stage: ${stageText}.${probeNote} This is an external-threat signal (it does not change your own posture score). Consider a takedown request, defensive registration, and monitoring; warn staff and customers of the lookalike. Korrith only observes it outside-in and never interacts with the site.`,
    });
  }

  const ev = await recordEvent({
    orgId, source: IMPERSONATION_AGENT, type: IMPERSONATION_EVENT, severity: "info", entityType: "client", entityId: clientId,
    payload: { status: realHits.length ? "found" : "clean", candidatesChecked: candidates.length, hits: realHits.map((h) => ({ candidate: h.candidate, signals: h.signals })) },
  });
  await reconcileCapabilityFindings(orgId, { sourceAgent: IMPERSONATION_AGENT, entityType: "client", entityId: clientId }, { scanRan: true, findings, scanEventId: ev.id });

  // Alert on a NEWLY appearing impersonation domain (composing the attack-surface new-asset diff), deduped.
  // Dispatched to the configured delivery channel (honest-unavailable "none" when no channel is set). This
  // is an external-threat signal: it surfaces and alerts but does NOT move the posture score.
  if (newOnes.length > 0) {
    const client = await prisma.client.findUnique({ where: { id: clientId }, select: { name: true } });
    for (const h of newOnes) {
      await emitAlert(orgId, {
        scope: "client", clientId, clientName: client?.name ?? null,
        type: "impersonation_domain", severity: h.signals.includes("content") || h.signals.includes("ct") ? "high" : "medium",
        title: `New lookalike domain detected: ${h.candidate}`,
        detail: `A real lookalike of the client's brand appeared (${h.signals.join(", ")}). External-threat signal; consider takedown. It does not change the posture score.`,
        dedupeKey: `impersonation:${clientId}:${h.candidate}`,
        payload: { candidate: h.candidate, signals: h.signals },
      }, { dispatch: opts.dispatch });
    }
  }

  if (realHits.length === 0) {
    await prisma.impersonationScanRun.create({ data: { orgId, clientId, status: "empty", candidatesChecked: candidates.length, hitCount: 0, newCount: 0, error: "no real lookalike found (honest-empty)" } });
    return { ok: true, status: "empty", candidatesChecked: candidates.length, hits: 0, newCount: 0, reason: "no real lookalike found" };
  }
  await prisma.impersonationScanRun.create({ data: { orgId, clientId, status: "ok", candidatesChecked: candidates.length, hitCount: realHits.length, newCount, error: `${realHits.length} real lookalike(s), ${newCount} new` } });
  return { ok: true, status: "ok", candidatesChecked: candidates.length, hits: realHits.length, newCount, reason: `${realHits.length} real lookalike(s), ${newCount} new` };
}

export async function runBrandImpersonationScan(orgId: string, opts: { provider?: ImpersonationProvider; fetchUrl?: ImpersonationDeps["fetchUrl"]; resolveMx?: ImpersonationDeps["resolveMx"]; rdap?: RdapProvider; dispatch?: DispatchFn; clientId?: string; now?: Date; signal?: AbortSignal } = {}): Promise<void> {
  const clients = opts.clientId
    ? await prisma.client.findMany({ where: { orgId, id: opts.clientId }, select: { id: true } })
    : await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true } });
  for (const c of clients) {
    if (opts.signal?.aborted) return; // the sweep timed this capability out; stop starting new client scans
    try {
      await scanBrandImpersonation(orgId, c.id, { provider: opts.provider, fetchUrl: opts.fetchUrl, resolveMx: opts.resolveMx, rdap: opts.rdap, dispatch: opts.dispatch, now: opts.now, signal: opts.signal });
    } catch {
      // never let one client break the pass
    }
  }
}

export type ImpersonationScopeState = {
  state: "live" | "available" | "unavailable";
  domainCount: number;
  activeCount: number; // with a content or CT signal (the strongest)
  newCount: number;
  lastRunStatus: string | null;
  lastReason: string | null;
  domains: { candidate: string; brandDomain: string; technique: string; signals: string[]; severity: string }[];
};

const NEW_WINDOW_MS = 14 * 86_400_000;

// The scope-aware impersonation state for the coverage catalog and panels. Scope-bound: a client sees only
// its own lookalikes; the estate rolls up the portfolio.
export async function brandImpersonationForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<ImpersonationScopeState> {
  const now = opts.now ?? new Date();
  const where = scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId };
  const [domains, lastRun] = await Promise.all([
    prisma.impersonationDomain.findMany({ where, orderBy: { firstSeenAt: "desc" } }),
    prisma.impersonationScanRun.findFirst({ where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId }, orderBy: { ranAt: "desc" } }),
  ]);
  const lastStatus = lastRun?.status ?? null;
  const state: ImpersonationScopeState["state"] = lastRun == null ? "available" : lastStatus === "unavailable" && domains.length === 0 ? "unavailable" : "live";
  return {
    state,
    domainCount: domains.length,
    activeCount: domains.filter((d) => d.signals.includes("content") || d.signals.includes("ct")).length,
    newCount: domains.filter((d) => now.getTime() - d.firstSeenAt.getTime() <= NEW_WINDOW_MS).length,
    lastRunStatus: lastStatus,
    lastReason: lastRun?.error ?? null,
    domains: domains.slice(0, 50).map((d) => ({ candidate: d.candidate, brandDomain: d.brandDomain, technique: d.technique, signals: d.signals, severity: d.severity })),
  };
}

// ---- Phase 3.1: the kill-chain view for the Adversary View page + the report -------------------------------

// One client-facing kill-chain domain: a REAL (confirmed) lookalike with its per-stage confirmed/clear/unknown
// chain. "armed" is true only when a weaponization or live signal is genuinely CONFIRMED (never on an unknown).
export type ImpersonationKillChainDomain = {
  candidate: string; brandDomain: string; technique: string; severity: string; signals: string[];
  stage: ImpersonationStage; peakStage: ImpersonationStage; armed: boolean;
  mail: StageState; content: StageState; live: StageState; httpProbed: boolean;
  firstSeenAt: string; weaponizedAt: string | null; liveAt: string | null;
};

// One estate roll-up row: per-client COUNTS ONLY (no single client's domain detail crosses the boundary).
export type ImpersonationClientRollup = { clientId: string; clientName: string; domainCount: number; armedCount: number; newCount: number };

export type ImpersonationKillChain = {
  scope: "estate" | "client";
  state: "live" | "available" | "unavailable";
  domainCount: number; armedCount: number; newCount: number;
  candidatesChecked: number; // the honest candidate-vs-confirmed framing (generated permutations vs confirmed real)
  lastRunStatus: string | null; lastReason: string | null;
  domains: ImpersonationKillChainDomain[]; // CLIENT detail (empty on estate)
  rollup: ImpersonationClientRollup[]; // ESTATE aggregate (empty on client)
};

// Read the honest per-stage states from a stored row's evidence. A row from before Phase 3.1 (no stored
// lifecycle) reads registered/unknown -- never a fabricated stage.
function stageStatesFromEvidence(evidence: unknown): { stage: ImpersonationStage; peakStage: ImpersonationStage; armed: boolean; mail: StageState; content: StageState; live: StageState; httpProbed: boolean; weaponizedAt: string | null; liveAt: string | null } {
  const lc = (evidence as { lifecycle?: ImpersonationLifecycle } | null)?.lifecycle ?? null;
  if (!lc) return { stage: "registered", peakStage: "registered", armed: false, mail: "unknown", content: "unknown", live: "unknown", httpProbed: false, weaponizedAt: null, liveAt: null };
  const st = killChainStates(lc);
  return { stage: lc.stage, peakStage: peakStageOf(lc), armed: st.armed, mail: st.mail, content: st.content, live: st.live, httpProbed: lc.httpProbed, weaponizedAt: lc.weaponizedAt, liveAt: lc.liveAt };
}

// The scope-aware kill-chain view. CLIENT: its own confirmed lookalikes, each with its per-stage
// confirmed/clear/unknown chain and armed status. ESTATE: a per-client COUNTS-ONLY roll-up that never leaks a
// single client's domain rows across the boundary.
export async function impersonationKillChainForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<ImpersonationKillChain> {
  const now = opts.now ?? new Date();
  const lastRun = await prisma.impersonationScanRun.findFirst({ where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId }, orderBy: { ranAt: "desc" } });
  const lastStatus = lastRun?.status ?? null;

  if (scope.kind === "client") {
    const rows = await prisma.impersonationDomain.findMany({ where: { orgId, clientId: scope.clientId }, orderBy: { firstSeenAt: "desc" } });
    const domains: ImpersonationKillChainDomain[] = rows.slice(0, 100).map((d) => {
      const s = stageStatesFromEvidence(d.evidence);
      return { candidate: d.candidate, brandDomain: d.brandDomain, technique: d.technique, severity: d.severity, signals: d.signals, stage: s.stage, peakStage: s.peakStage, armed: s.armed, mail: s.mail, content: s.content, live: s.live, httpProbed: s.httpProbed, firstSeenAt: d.firstSeenAt.toISOString(), weaponizedAt: s.weaponizedAt, liveAt: s.liveAt };
    });
    const armedCount = rows.filter((d) => stageStatesFromEvidence(d.evidence).armed).length;
    const state = lastRun == null ? "available" : lastStatus === "unavailable" && rows.length === 0 ? "unavailable" : "live";
    return { scope: "client", state, domainCount: rows.length, armedCount, newCount: rows.filter((d) => now.getTime() - d.firstSeenAt.getTime() <= NEW_WINDOW_MS).length, candidatesChecked: lastRun?.candidatesChecked ?? 0, lastRunStatus: lastStatus, lastReason: lastRun?.error ?? null, domains, rollup: [] };
  }

  // Estate: per-client COUNTS ONLY. Evidence is read only to compute the armed count; no single client's
  // domain rows are ever returned in the estate view.
  const [clients, rows] = await Promise.all([
    prisma.client.findMany({ where: { orgId }, select: { id: true, name: true }, orderBy: { name: "asc" } }),
    prisma.impersonationDomain.findMany({ where: { orgId }, select: { clientId: true, firstSeenAt: true, evidence: true } }),
  ]);
  const byClient = new Map<string, { domainCount: number; armedCount: number; newCount: number }>();
  for (const c of clients) byClient.set(c.id, { domainCount: 0, armedCount: 0, newCount: 0 });
  for (const d of rows) {
    const agg = byClient.get(d.clientId) ?? { domainCount: 0, armedCount: 0, newCount: 0 };
    agg.domainCount++;
    if (stageStatesFromEvidence(d.evidence).armed) agg.armedCount++;
    if (now.getTime() - d.firstSeenAt.getTime() <= NEW_WINDOW_MS) agg.newCount++;
    byClient.set(d.clientId, agg);
  }
  const rollup: ImpersonationClientRollup[] = clients.map((c) => ({ clientId: c.id, clientName: c.name, ...byClient.get(c.id)! }));
  const domainCount = rollup.reduce((n, r) => n + r.domainCount, 0);
  const armedCount = rollup.reduce((n, r) => n + r.armedCount, 0);
  const newCount = rollup.reduce((n, r) => n + r.newCount, 0);
  const state = lastRun == null ? "available" : lastStatus === "unavailable" && domainCount === 0 ? "unavailable" : "live";
  return { scope: "estate", state, domainCount, armedCount, newCount, candidatesChecked: lastRun?.candidatesChecked ?? 0, lastRunStatus: lastStatus, lastReason: lastRun?.error ?? null, domains: [], rollup };
}
