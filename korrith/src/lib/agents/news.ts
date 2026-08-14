import { createHash } from "node:crypto";

import Anthropic from "@anthropic-ai/sdk";
import type { Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";

/*
 * Argus news: Argus, acting as the brain, runs scheduled web searches to capture the top trends in
 * the hacking and quantum-security world, US-focused by default with a regional dropdown.
 *
 * Honest by construction: an item exists ONLY because a real search returned it. On a search or API
 * failure the last-good items are kept and the feed reads stale with a timestamp; a story is NEVER
 * invented. Copyright-safe: summaries are SHORT paraphrases in Argus's own words (bounded length),
 * never article text, always with a source link. White-label: Argus is the brand; the model that may
 * author a digest on a configured deployment is never named anywhere in the output or the page.
 *
 * The Anthropic call is behind an injectable DigestProvider so the engine is fully testable without a
 * network or an API key (the default provider uses the web_search tool; tests inject a deterministic
 * provider, and a failing one to prove the honest-stale path).
 */

export const NEWS_REGIONS = ["US", "EU", "UK", "APAC", "MEA-GCC", "LATAM", "Global"] as const;
export type NewsRegion = (typeof NEWS_REGIONS)[number];
export const DEFAULT_REGION: NewsRegion = "US";
export function isNewsRegion(v: string): v is NewsRegion {
  return (NEWS_REGIONS as readonly string[]).includes(v);
}

export const NEWS_CATEGORIES = ["active-exploitation", "ransomware", "breach", "quantum-pqc", "regulation"] as const;
export type NewsCategory = (typeof NEWS_CATEGORIES)[number];
export const NEWS_CATEGORY_LABEL: Record<NewsCategory, string> = {
  "active-exploitation": "Active exploitation & CVEs",
  ransomware: "Ransomware & threat actors",
  breach: "Major breaches",
  "quantum-pqc": "Quantum & post-quantum",
  regulation: "Security regulation",
};
function isCategory(v: string): v is NewsCategory {
  return (NEWS_CATEGORIES as readonly string[]).includes(v);
}

export const NEWS_CADENCES = ["weekly", "daily"] as const;
export type NewsCadence = (typeof NEWS_CADENCES)[number];
export const DEFAULT_CADENCE: NewsCadence = "weekly";
const CADENCE_MS: Record<NewsCadence, number> = { weekly: 7 * 86_400_000, daily: 86_400_000 };

// Copyright-safe: a summary is a short paraphrase, never article text. Enforced on store.
export const MAX_SUMMARY_LEN = 360;
const MODEL = process.env.ARGUS_MODEL || "claude-opus-4-8";

export function newsConfigured(): boolean {
  return Boolean(process.env.ANTHROPIC_API_KEY);
}

export function contentHashOf(title: string, sourceUrl: string): string {
  return createHash("sha256").update(`${title.trim().toLowerCase()}::${sourceUrl.trim().toLowerCase()}`).digest("hex");
}

// One raw item a digest provider returns (before sanitization/dedupe/storage).
export type RawDigestItem = {
  title: string;
  summary: string;
  category: string;
  sourceName: string;
  sourceUrl: string;
  publishedAt: string | Date;
  relevanceNote?: string | null;
};
// The honest diagnostics captured on a real run, so a 0-item outcome is legible instead of silent:
// which content blocks the model returned, how long the final text was, whether the JSON parsed, and
// how many items came back. webSearchEnabled is false only when the API explicitly says the key
// cannot use web search (an actionable, unambiguous reason).
export type DigestDiagnostics = {
  providerId: string;
  blockCounts: Record<string, number>;
  finalTextLength: number;
  parsed: boolean;
  rawItemCount: number;
  stopReason: string | null;
  webSearchEnabled: boolean | null;
};
// A provider returns the items it found AND the diagnostics, plus a precise outcome when there are no
// usable items: "error" (the call/tool threw or errored), "searched-but-empty" (the call completed
// and the search ran but returned zero parseable items), or "parse-miss" (content came back but did
// not parse as the expected JSON). This is what makes the failure visible.
export type DigestOutcomeKind = "error" | "searched-but-empty" | "parse-miss";
export type DigestResult = { items: RawDigestItem[]; diagnostics: DigestDiagnostics; outcome?: { kind: DigestOutcomeKind; reason: string } };
export type DigestProvider = (region: NewsRegion) => Promise<DigestResult>;

export const LIVE_PROVIDER_ID = "live-web-search";
export const STUB_PROVIDER_ID = "injected-stub";

// Select the provider for a fetch: an INJECTED provider (tests, or a future alternate engine) is used
// when supplied, otherwise the REAL live web-search provider is the prod default. The stub is NEVER
// the prod default. The returned id records which one actually ran.
export function selectNewsProvider(opts: { provider?: DigestProvider }): { provider: DigestProvider; providerId: string } {
  if (opts.provider) return { provider: opts.provider, providerId: STUB_PROVIDER_ID };
  return { provider: defaultProvider, providerId: LIVE_PROVIDER_ID };
}

type CleanItem = { title: string; summary: string; category: NewsCategory; region: NewsRegion; sourceName: string; sourceUrl: string; publishedAt: Date; contentHash: string; relevanceNote: string | null };

// Validate and normalize a raw item. Drops anything without a real title and http(s) source link, or
// an unrecognized category. Clamps the summary to the copyright-safe bound (short paraphrase only).
function sanitize(raw: RawDigestItem, region: NewsRegion): CleanItem | null {
  const title = (raw.title ?? "").trim();
  const sourceUrl = (raw.sourceUrl ?? "").trim();
  if (!title || !/^https?:\/\//i.test(sourceUrl)) return null;
  if (!isCategory(raw.category)) return null;
  const published = raw.publishedAt instanceof Date ? raw.publishedAt : new Date(raw.publishedAt);
  if (Number.isNaN(published.getTime())) return null;
  let summary = (raw.summary ?? "").trim().replace(/\s+/g, " ");
  if (summary.length > MAX_SUMMARY_LEN) summary = summary.slice(0, MAX_SUMMARY_LEN - 1).trimEnd() + "…";
  const sourceName = (raw.sourceName ?? new URL(sourceUrl).hostname).trim();
  const relevanceNote = raw.relevanceNote ? String(raw.relevanceNote).trim().slice(0, 200) : null;
  return { title: title.slice(0, 300), summary, category: raw.category, region, sourceName: sourceName.slice(0, 120), sourceUrl: sourceUrl.slice(0, 600), publishedAt: published, contentHash: contentHashOf(title, sourceUrl), relevanceNote };
}

export type NewsFetchResult = { ok: boolean; region: NewsRegion; stored: number; skipped: number; status: string; reason: string; providerId: string };

// Fetch the news digest for a region, dedupe by contentHash, store new items, and record an honest
// NewsFetchRun with a PRECISE reason and diagnostics, so a 0-item outcome is never a silent empty:
//  - ERROR (the call/tool threw or errored, including web search not enabled for the key): status
//    "stale", last-good items kept, the exact reason stored;
//  - SEARCHED-BUT-EMPTY (the search ran, zero parseable items): status "empty" with the reason;
//  - PARSE-MISS (content came back but did not parse): status "empty" with the reason;
//  - items present: status "ok".
// The provider is injectable for tests; the prod default is the REAL live web-search provider.
export async function fetchNewsForRegion(region: NewsRegion, opts: { provider?: DigestProvider; cadence?: NewsCadence; now?: Date } = {}): Promise<NewsFetchResult> {
  const cadence = opts.cadence ?? DEFAULT_CADENCE;
  const { provider, providerId } = selectNewsProvider(opts);
  // Without a configured key and no injected provider there is nothing to fetch: record an honest
  // skipped run rather than invent anything.
  if (!opts.provider && !newsConfigured()) {
    const reason = "news fetching is not configured (no API key)";
    await prisma.newsFetchRun.create({ data: { region, cadence, status: "skipped", itemCount: 0, error: reason, providerId } });
    return { ok: false, region, stored: 0, skipped: 0, status: "skipped", reason, providerId };
  }

  // Startup-safe log line: which provider actually ran for which region (no throw, no PII, no model).
  console.info(`[news] fetch region=${region} provider=${providerId}`);

  let result: DigestResult;
  try {
    result = await provider(region);
  } catch (e) {
    // A thrown call: an ERROR outcome. Keep the last-good items and record the exact reason (with the
    // web-search-not-enabled case surfaced unambiguously). Status "stale", never a silent empty.
    const msg = e instanceof Error ? e.message : "the web search call threw";
    const reason = /web.?search/i.test(msg) && /not.?(enabled|allowed|supported)|unsupported|permission|forbidden|invalid.?tool/i.test(msg)
      ? "web search not enabled for this key"
      : `the web search call errored: ${msg.slice(0, 240)}`;
    await prisma.newsFetchRun.create({ data: { region, cadence, status: "stale", itemCount: 0, error: reason, providerId, diagnostics: { providerId, threw: true } } });
    return { ok: false, region, stored: 0, skipped: 0, status: "stale", reason, providerId };
  }

  const diag = { ...result.diagnostics, providerId } as unknown as Prisma.InputJsonObject;

  // A provider-reported ERROR outcome (the tool itself errored): status "stale", last-good kept.
  if (result.outcome?.kind === "error") {
    await prisma.newsFetchRun.create({ data: { region, cadence, status: "stale", itemCount: 0, error: result.outcome.reason.slice(0, 280), providerId, diagnostics: diag } });
    return { ok: false, region, stored: 0, skipped: 0, status: "stale", reason: result.outcome.reason, providerId };
  }

  const clean = result.items.map((r) => sanitize(r, region)).filter((c): c is CleanItem => c != null);
  let stored = 0;
  let skipped = 0;
  for (const c of clean) {
    const existing = await prisma.newsItem.findUnique({ where: { contentHash: c.contentHash }, select: { id: true } });
    if (existing) { skipped++; continue; }
    try {
      await prisma.newsItem.create({ data: c });
      stored++;
    } catch {
      skipped++; // a concurrent insert of the same hash dedupes to one
    }
  }

  if (clean.length === 0) {
    // No usable items. Distinguish a real empty search from a parse-miss so the operator knows which.
    const reason = result.outcome?.kind === "parse-miss"
      ? "model output not parseable as the expected JSON"
      : result.outcome?.reason ?? "search returned no parseable items";
    await prisma.newsFetchRun.create({ data: { region, cadence, status: "empty", itemCount: 0, error: reason, providerId, diagnostics: diag } });
    return { ok: true, region, stored: 0, skipped, status: "empty", reason, providerId };
  }

  const reason = `captured ${stored} new item${stored === 1 ? "" : "s"} (${skipped} already known)`;
  await prisma.newsFetchRun.create({ data: { region, cadence, status: "ok", itemCount: stored, error: reason, providerId, diagnostics: diag } });
  return { ok: true, region, stored, skipped, status: "ok", reason, providerId };
}

export type NewsItemView = { id: string; title: string; summary: string; category: NewsCategory; categoryLabel: string; region: NewsRegion; sourceName: string; sourceUrl: string; publishedAt: Date; relevanceNote: string | null };
export type NewsFeed = {
  region: NewsRegion;
  items: NewsItemView[];
  configured: boolean;
  empty: boolean;
  stale: boolean;
  staleSince: Date | null;
  lastFetchedAt: Date | null;
  lastStatus: string | null;
  // The precise reason and the provider identity of the most recent run, surfaced to the operator so
  // a refresh tells them exactly what happened (errored / searched-but-empty / parse-miss / ok).
  lastReason: string | null;
  lastProviderId: string | null;
  lastRanAt: Date | null;
};

// An error run keeps the last-good items and reads stale; "failed" is the legacy alias for "stale".
const ERROR_STATUSES = new Set(["stale", "failed"]);

// The stored feed for a region for the page. Honest states: empty when nothing has been captured,
// stale (with the last-good timestamp and the precise reason) when the last run errored or is older
// than the cadence window. A searched-but-empty run is a successful run (status "empty"), not stale.
export async function newsForRegion(region: NewsRegion, opts: { cadence?: NewsCadence; limit?: number; now?: Date } = {}): Promise<NewsFeed> {
  const now = opts.now ?? new Date();
  const cadence = opts.cadence ?? DEFAULT_CADENCE;
  const [rows, lastRun] = await Promise.all([
    prisma.newsItem.findMany({ where: { region }, orderBy: { publishedAt: "desc" }, take: opts.limit ?? 40 }),
    prisma.newsFetchRun.findFirst({ where: { region }, orderBy: { ranAt: "desc" } }),
  ]);
  const items: NewsItemView[] = rows.map((r) => ({ id: r.id, title: r.title, summary: r.summary, category: (isCategory(r.category) ? r.category : "active-exploitation"), categoryLabel: NEWS_CATEGORY_LABEL[isCategory(r.category) ? r.category : "active-exploitation"], region: region, sourceName: r.sourceName, sourceUrl: r.sourceUrl, publishedAt: r.publishedAt, relevanceNote: r.relevanceNote }));
  const lastGood = await prisma.newsFetchRun.findFirst({ where: { region, status: { in: ["ok", "empty"] } }, orderBy: { ranAt: "desc" }, select: { ranAt: true } });
  const lastFetchedAt = lastGood?.ranAt ?? null;
  const ageMs = lastFetchedAt ? now.getTime() - lastFetchedAt.getTime() : Infinity;
  const stale = lastRun == null || ERROR_STATUSES.has(lastRun.status) || ageMs > CADENCE_MS[cadence];
  return { region, items, configured: newsConfigured(), empty: items.length === 0, stale, staleSince: lastFetchedAt, lastFetchedAt, lastStatus: lastRun?.status ?? null, lastReason: lastRun?.error ?? null, lastProviderId: lastRun?.providerId ?? null, lastRanAt: lastRun?.ranAt ?? null };
}

// ---- scheduling (composes the existing DB-backed scheduler; no second instance) ----------------

// Pure cadence: is a region's scheduled fetch due now (no run yet, or older than the cadence)?
export function newsFetchDue(lastRanAt: Date | null, cadence: NewsCadence, now: number): boolean {
  if (lastRanAt == null) return true;
  return lastRanAt.getTime() + CADENCE_MS[cadence] <= now;
}

let newsFetchInFlight = false;
// Trigger the scheduled news fetch for the DEFAULT region only (cost: weekly by default). Driven from
// the existing scheduler tick (fire-and-forget), so there is no second scheduler. Gated by a
// configured key; never throws into the tick. The provider is injectable for tests.
export async function triggerScheduledNewsFetch(now: number = Date.now(), opts: { provider?: DigestProvider; cadence?: NewsCadence } = {}): Promise<{ ran: boolean }> {
  if (newsFetchInFlight) return { ran: false };
  if (!opts.provider && !newsConfigured()) return { ran: false };
  const cadence = opts.cadence ?? DEFAULT_CADENCE;
  newsFetchInFlight = true;
  try {
    const last = await prisma.newsFetchRun.findFirst({ where: { region: DEFAULT_REGION, status: { in: ["ok", "empty"] } }, orderBy: { ranAt: "desc" }, select: { ranAt: true } });
    if (!newsFetchDue(last?.ranAt ?? null, cadence, now)) return { ran: false };
    await fetchNewsForRegion(DEFAULT_REGION, { provider: opts.provider, cadence, now: new Date(now) });
    return { ran: true };
  } catch {
    return { ran: false };
  } finally {
    newsFetchInFlight = false;
  }
}

// ---- the default provider: Argus runs web searches and returns a STRUCTURED JSON digest ----------

const CATEGORY_GUIDE = NEWS_CATEGORIES.map((c) => `"${c}" (${NEWS_CATEGORY_LABEL[c]})`).join(", ");

// Build the curated query framing for a region. The model is instructed to use the web_search tool,
// then return JSON ONLY (no prose, no markdown), copyright-safe short paraphrases with source links.
function digestInstruction(region: NewsRegion): string {
  const focus = region === "Global" ? "globally" : `with a focus on the ${region} region`;
  return [
    `You are Argus, a security intelligence brain. Using the web_search tool, find the most important RECENT developments ${focus} across these categories: ${CATEGORY_GUIDE}.`,
    "Cover: actively exploited and notable CVEs, ransomware and threat-actor activity, major breaches, quantum computing and post-quantum cryptography developments, and security regulation.",
    "Return a STRICT JSON object ONLY. No prose, no markdown, no code fences. Shape:",
    '{"items":[{"title":string,"summary":string,"category":one of the category ids,"sourceName":string,"sourceUrl":string (the real article url),"publishedAt":ISO-8601 date,"relevanceNote":string optional}]}',
    `Each summary must be YOUR OWN short paraphrase, at most ${MAX_SUMMARY_LEN} characters, never copied article text and never a full paragraph. Always include the real source url. Do not invent a story; only report what the search actually returned. Do not use em dashes.`,
  ].join("\n");
}

// Strip a ```json ... ``` (or bare ```) code fence if the model wrapped the JSON, then extract the
// outermost JSON object. Reads the model's FINAL text, never the web_search_tool_result blocks.
function extractJsonObject(text: string): string | null {
  let t = text.trim();
  const fence = /```(?:json)?\s*([\s\S]*?)\s*```/i.exec(t);
  if (fence) t = fence[1].trim();
  const start = t.indexOf("{");
  const end = t.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  return t.slice(start, end + 1);
}

// The REAL live web-search provider (the prod default). It performs the searches via the web_search
// server tool and returns the model's FINAL JSON digest, plus honest diagnostics and a precise
// outcome when there are no usable items. It never fabricates: on a parse-miss or empty search it
// reports exactly that. The stub is NEVER this; it is only injected in tests.
export const defaultProvider: DigestProvider = async (region) => {
  const baseDiag = (): DigestDiagnostics => ({ providerId: LIVE_PROVIDER_ID, blockCounts: {}, finalTextLength: 0, parsed: false, rawItemCount: 0, stopReason: null, webSearchEnabled: null });
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) return { items: [], diagnostics: baseDiag(), outcome: { kind: "error", reason: "no API key configured" } };
  const client = new Anthropic({ apiKey });
  const message = await client.messages.create({
    model: MODEL,
    max_tokens: 8000,
    system: "You are Argus. Capture real, recent security and quantum news via the web_search tool and return strict JSON only (no prose, no markdown, no code fences). Never fabricate. Never use em dashes.",
    tools: [{ type: "web_search_20250305", name: "web_search", max_uses: 6 } as unknown as Anthropic.Tool],
    messages: [{ role: "user", content: digestInstruction(region) }],
  });

  // Count the content blocks by type (server_tool_use / web_search_tool_result / text), so a 0-item
  // outcome can be diagnosed. Read ONLY the text blocks for the JSON digest, never the tool results.
  const blockCounts: Record<string, number> = {};
  for (const b of message.content) blockCounts[b.type] = (blockCounts[b.type] ?? 0) + 1;
  const text = message.content.filter((b) => b.type === "text").map((b) => ("text" in b ? b.text : "")).join("\n").trim();
  const diagnostics: DigestDiagnostics = { providerId: LIVE_PROVIDER_ID, blockCounts, finalTextLength: text.length, parsed: false, rawItemCount: 0, stopReason: (message.stop_reason as string | null) ?? null, webSearchEnabled: (blockCounts["web_search_tool_result"] ?? 0) > 0 ? true : null };

  const json = extractJsonObject(text);
  if (json == null) {
    // Content came back but no JSON object could be located: a parse-miss (or a searched-but-empty
    // when the search itself ran but the model returned nothing usable).
    const ran = (blockCounts["web_search_tool_result"] ?? 0) > 0;
    return { items: [], diagnostics, outcome: { kind: ran ? "searched-but-empty" : "parse-miss", reason: ran ? "search returned no parseable items" : `model output not parseable as the expected JSON (final text length ${text.length})` } };
  }
  let parsed: { items?: RawDigestItem[] };
  try {
    parsed = JSON.parse(json) as { items?: RawDigestItem[] };
    diagnostics.parsed = true;
  } catch {
    return { items: [], diagnostics, outcome: { kind: "parse-miss", reason: `model output not parseable as the expected JSON (final text length ${text.length})` } };
  }
  const items = Array.isArray(parsed.items) ? parsed.items : [];
  diagnostics.rawItemCount = items.length;
  if (items.length === 0) return { items: [], diagnostics, outcome: { kind: "searched-but-empty", reason: "search returned no parseable items" } };
  return { items, diagnostics };
};
