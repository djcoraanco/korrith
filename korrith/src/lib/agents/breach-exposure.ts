import { createHash } from "node:crypto";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { isDomainScannable } from "@/lib/domain-verify";
import { breachIntelConfigFromEnv, makeBreachIntelProvider } from "@/lib/agents/breach-intel";
import { isBreachClosureEvidence } from "@/lib/agents/credential-exposure-lifecycle";
import type { ActiveScope } from "@/lib/profile";

/*
 * Breach / infostealer exposure monitoring (breach-exposure): monitor a client's OWN assets (their
 * verified domains and the corporate email-addresses on them) for exposure in breach corpora and
 * infostealer / stealer logs, and surface confirmed exposures as real findings with a rotate-now
 * recommendation.
 *
 * PROVIDER (load-bearing): fetchBreachIntel sits behind an INJECTABLE provider, exactly like News and
 * KEV. The repo default is a benign no-op that reads HONEST-UNAVAILABLE ("no breach-intel source
 * configured"), NEVER a fabricated clean: claiming "no exposed credentials" when nothing was queried is
 * a lie. The real provider (the chosen breach-intel subprocessor) is wired only at the deploy boundary;
 * the repo holds no subprocessor credential and no real query.
 *
 * PII DISCIPLINE (load-bearing): this data contains credentials. Korrith reports the EXPOSURE, never the
 * secret. It stores ONLY a sha256 fingerprint plus metadata (which asset, breach vs stealer, date,
 * count); the plaintext password, cookie or token is NEVER stored, returned or displayed, and the
 * recommendation is rotate immediately. Customer/end-user data appears in aggregate only (a count),
 * never an individual's name, email or content.
 *
 * GROUNDING + SCOPE (load-bearing): query and match ONLY the client's own verified assets. A finding
 * attaches only to a real exposure genuinely matching a real asset, derivedFrom the provider hit plus
 * the asset. No speculation; honest-empty is common.
 *
 * DEPLOY NOTE (operator): going live requires choosing and contracting a breach-intel subprocessor,
 * disclosing it in the DPA and subprocessor list, and wiring the provider at the deploy boundary. Until
 * then the capability reads honest-unavailable. (Stated here and in the report; not wired in the repo.)
 */

export const BREACH_AGENT = "breach-exposure";
export const BREACH_EVENT = "breach-exposure.checked";

// One raw provider hit. The secret is present ONLY transiently for fingerprinting; it is NEVER stored,
// returned beyond this function, logged, or displayed.
export type BreachHit = {
  asset: string; // the client asset the provider matched (a domain or email-domain)
  exposureType: "credential" | "corporate-account" | "stealer-log";
  sourceType: "breach" | "stealer";
  secret?: string; // transient, fingerprinted then discarded; never persisted in plaintext
  breachDate?: string; // ISO date
  count?: number; // aggregate count of exposed records (end-user data in aggregate only)
};

// The injectable provider. configured:false is the honest "no source configured" state (the repo
// default), distinct from a configured provider that errors (stale) or returns nothing (empty).
export type BreachIntelProvider = {
  id: string;
  configured: boolean;
  query: (assets: string[]) => Promise<BreachHit[]>;
};

// The repo default: a benign no-op. It reads HONEST-UNAVAILABLE, never a fabricated clean. The real
// subprocessor is wired only at the deploy boundary.
export const noopBreachProvider: BreachIntelProvider = {
  id: "none",
  configured: false,
  query: async () => {
    throw new Error("no breach-intel source configured");
  },
};

// The env-gated default: the real vendor provider (DeHashed by default) ONLY when BREACH_INTEL_API_KEY is
// wired at the deploy boundary AFTER the go-live gate (counsel review + signed terms + subprocessor list +
// DPA disclosure); otherwise the honest-unavailable no-op. DISABLED BY DEFAULT: with no key this is the
// no-op, so the repo never silently queries a live breach feed. Tests inject an explicit stub.
export function breachProviderFromEnv(): BreachIntelProvider {
  const cfg = breachIntelConfigFromEnv();
  return cfg ? makeBreachIntelProvider(cfg) : noopBreachProvider;
}

// The single representation of a secret that ever leaves this module: a sha256 fingerprint. Mirrors the
// credential-validation secret discipline (the secret itself is never persisted in plaintext).
export function exposureFingerprint(secret: string): string {
  return `sha256:${createHash("sha256").update(secret).digest("hex").slice(0, 16)}`;
}

// Severity by recency and type: a fresh stealer-log credential is the most urgent (actively used by
// infostealer operators), an old breach credential the least. Priority through severity only.
export function exposureSeverity(sourceType: "breach" | "stealer", exposureType: BreachHit["exposureType"], breachDate: Date | null, now: Date): Severity {
  const ageDays = breachDate ? (now.getTime() - breachDate.getTime()) / 86_400_000 : Infinity;
  if (sourceType === "stealer" || exposureType === "stealer-log") return ageDays <= 90 ? "high" : "medium";
  if (exposureType === "corporate-account") return "medium";
  return ageDays <= 365 ? "medium" : "low";
}

// The client's own verified assets to query: its verified domains (the corporate email-domains are the
// same registrable names). Only verified, scannable domains are in scope (grounding boundary).
async function clientAssets(orgId: string, clientId: string): Promise<string[]> {
  const sites = await prisma.site.findMany({ where: { orgId, clientId, domain: { isNot: null } }, select: { domain: true } });
  const assets = new Set<string>();
  for (const s of sites) if (s.domain && isDomainScannable(s.domain)) assets.add(s.domain.name.split(":")[0].trim().toLowerCase());
  return [...assets];
}

export type BreachExposureResult = { ok: boolean; status: "ok" | "empty" | "unavailable" | "stale"; hits: number; reason: string };

function exposureTitle(asset: string, hit: BreachHit): string {
  const kind = hit.exposureType === "stealer-log" ? "infostealer (stealer-log) credential exposure" : hit.exposureType === "corporate-account" ? "exposed corporate account" : "leaked credential exposure";
  return `${kind} on ${asset} (${hit.sourceType === "stealer" ? "stealer log" : "breach corpus"}${hit.breachDate ? `, ${hit.breachDate.slice(0, 7)}` : ""})`.slice(0, 200);
}

function exposureRecommendation(asset: string, hit: BreachHit): string {
  const aggregate = hit.count && hit.count > 1 ? ` ${hit.count} affected records were exposed in aggregate.` : "";
  // The recommendation NEVER carries the secret: only the asset, the source type and the rotate action.
  return `A credential for ${asset} was found exposed in a ${hit.sourceType === "stealer" ? "stealer/infostealer log" : "breach corpus"}.${aggregate} Rotate the affected credentials immediately and enforce MFA on the account. Treat any reused password as compromised across services. The exposed secret is never stored or shown by Korrith; only a fingerprint is kept to recognise the same exposure across runs.`;
}

// Monitor one client's verified assets for breach/stealer exposure. Honest states are DISTINCT:
// unavailable (no provider configured), stale (provider errored, last-good findings kept), empty (a real
// query with no hits), ok (hits). On hits it creates real findings (rotate-now), storing ONLY a
// fingerprint plus metadata. Grounded + scope-bound: a hit must match one of the client's own assets.
export async function monitorBreachExposure(orgId: string, clientId: string, opts: { provider?: BreachIntelProvider; now?: Date } = {}): Promise<BreachExposureResult> {
  // Default to the env-gated provider: the real vendor (DeHashed by default) only when wired at deploy
  // after the go-live gate, else the honest-unavailable no-op. The repo/gate (no key) stays no-op.
  const now = opts.now ?? new Date();
  const provider = opts.provider ?? breachProviderFromEnv();
  const assets = await clientAssets(orgId, clientId);

  // HONEST-UNAVAILABLE: no provider configured. Never a fabricated clean; no finding is resolved.
  if (!provider.configured) {
    await prisma.breachIntelRun.create({ data: { orgId, clientId, status: "unavailable", hitCount: 0, error: "no breach-intel source configured" } });
    return { ok: false, status: "unavailable", hits: 0, reason: "no breach-intel source configured" };
  }
  if (assets.length === 0) {
    await prisma.breachIntelRun.create({ data: { orgId, clientId, status: "empty", hitCount: 0, error: "no verified asset to query" } });
    return { ok: true, status: "empty", hits: 0, reason: "no verified asset to query" };
  }

  let raw: BreachHit[];
  try {
    raw = await provider.query(assets);
  } catch (e) {
    // STALE: a configured provider errored. Keep the last-good findings (scanRan stays false below).
    const reason = `the breach-intel provider errored: ${e instanceof Error ? e.message.slice(0, 200) : "query failed"}`;
    await prisma.breachIntelRun.create({ data: { orgId, clientId, status: "stale", hitCount: 0, error: reason } });
    return { ok: false, status: "stale", hits: 0, reason };
  }

  // Grounded + scope-bound: keep only hits matching one of the client's OWN verified assets.
  const assetSet = new Set(assets);
  const hits = raw.filter((h) => assetSet.has(h.asset.trim().toLowerCase()));

  const ev = await recordEvent({ orgId, source: BREACH_AGENT, type: BREACH_EVENT, severity: "info", entityType: "client", entityId: clientId, payload: { assetsQueried: assets.length, hitCount: hits.length } });

  const findings: CapabilityFindingInput[] = [];
  for (const h of hits) {
    const asset = h.asset.trim().toLowerCase();
    const breachDate = h.breachDate ? new Date(h.breachDate) : null;
    const severity = exposureSeverity(h.sourceType, h.exposureType, breachDate && !Number.isNaN(breachDate.getTime()) ? breachDate : null, now);
    // PII discipline: fingerprint the secret transiently, then it is discarded. If the provider sent no
    // secret, fingerprint the stable identity (asset + type + date) so dedupe still works without a secret.
    const fingerprint = exposureFingerprint(h.secret ?? `${asset}|${h.exposureType}|${h.breachDate ?? ""}`);
    await prisma.breachExposure.upsert({
      where: { orgId_clientId_asset_fingerprint: { orgId, clientId, asset, fingerprint } },
      create: { orgId, clientId, asset, exposureType: h.exposureType, sourceType: h.sourceType, fingerprint, breachDate: breachDate && !Number.isNaN(breachDate.getTime()) ? breachDate : null, count: h.count ?? 1, severity, firstSeenAt: now, lastSeenAt: now },
      update: { lastSeenAt: now, count: h.count ?? 1, severity },
    });
    findings.push({ title: exposureTitle(asset, h), severity, recommendation: exposureRecommendation(asset, h) });
  }

  // Phase 3.2 re-proof durability: a credential proven DEAD on a real gated re-check (re-proven-closed) must
  // STAY closed. The breach corpus keeps the old (now-dead) credential forever, so it re-detects every sweep;
  // without this guard reconcile would re-open the closed finding as a NEW row. We therefore drop any finding
  // whose title is already re-proven-closed for this client (honoring the earned closure, not re-detecting).
  const closed = await prisma.insight.findMany({ where: { orgId, entityId: clientId, sourceAgent: BREACH_AGENT, entityType: "client", status: "resolved" }, select: { title: true, resolutionEvidence: true } });
  const closedTitles = new Set(closed.filter((c) => isBreachClosureEvidence(c.resolutionEvidence)).map((c) => c.title.trim().toLowerCase()));
  const liveFindings = closedTitles.size === 0 ? findings : findings.filter((f) => !closedTitles.has(f.title.trim().toLowerCase()));

  // scanRan true only for a real ok/empty run, so a stale/unavailable run never resolves last-good findings.
  await reconcileCapabilityFindings(orgId, { sourceAgent: BREACH_AGENT, entityType: "client", entityId: clientId }, { scanRan: true, findings: liveFindings, scanEventId: ev.id });

  if (hits.length === 0) {
    await prisma.breachIntelRun.create({ data: { orgId, clientId, status: "empty", hitCount: 0, error: "no exposure found for the client's assets" } });
    return { ok: true, status: "empty", hits: 0, reason: "no exposure found (honest-empty)" };
  }
  await prisma.breachIntelRun.create({ data: { orgId, clientId, status: "ok", hitCount: hits.length, error: `${hits.length} exposure(s) found` } });
  return { ok: true, status: "ok", hits: hits.length, reason: `${hits.length} exposure(s) found` };
}

// Run breach-exposure monitoring for every active client (continuous, on the sweep cadence). Best
// effort per client. With the default no-op provider every run reads honest-unavailable.
export async function runBreachExposure(orgId: string, opts: { provider?: BreachIntelProvider; clientId?: string; now?: Date } = {}): Promise<void> {
  const clients = opts.clientId
    ? await prisma.client.findMany({ where: { orgId, id: opts.clientId }, select: { id: true } })
    : await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true } });
  for (const c of clients) {
    try {
      await monitorBreachExposure(orgId, c.id, { provider: opts.provider, now: opts.now });
    } catch {
      // never let one client break the pass
    }
  }
}

export type BreachScopeState = {
  state: "live" | "unavailable" | "available";
  configured: boolean;
  exposureCount: number;
  stealerCount: number;
  lastRunStatus: string | null;
  lastReason: string | null;
  // PII-safe rows: asset + type + date + severity + fingerprint, NEVER a secret.
  exposures: { asset: string; exposureType: string; sourceType: string; breachDate: string | null; severity: Severity; fingerprint: string }[];
};

// The scope-aware breach-exposure state for the coverage catalog and panels. Scope-bound: a client sees
// only its own exposures. PII-safe: only fingerprints and metadata, never a secret.
export async function breachExposureForScope(orgId: string, scope: ActiveScope): Promise<BreachScopeState> {
  const where = scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId };
  const [rows, lastRun] = await Promise.all([
    prisma.breachExposure.findMany({ where, orderBy: { firstSeenAt: "desc" } }),
    prisma.breachIntelRun.findFirst({ where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId }, orderBy: { ranAt: "desc" } }),
  ]);
  const lastStatus = lastRun?.status ?? null;
  // unavailable when the last run reads unavailable (no provider) and nothing is stored; else live (with
  // any stored last-good) or available before any run. Honest: unavailable is never "clean".
  const state: BreachScopeState["state"] = lastRun == null ? "available" : lastStatus === "unavailable" && rows.length === 0 ? "unavailable" : "live";
  return {
    state,
    configured: lastStatus != null && lastStatus !== "unavailable",
    exposureCount: rows.length,
    stealerCount: rows.filter((r) => r.sourceType === "stealer").length,
    lastRunStatus: lastStatus,
    lastReason: lastRun?.error ?? null,
    exposures: rows.slice(0, 50).map((r) => ({ asset: r.asset, exposureType: r.exposureType, sourceType: r.sourceType, breachDate: r.breachDate ? r.breachDate.toISOString().slice(0, 10) : null, severity: r.severity, fingerprint: r.fingerprint })),
  };
}
