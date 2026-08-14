import { execFile } from "node:child_process";

import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";

/*
 * crowdsec: real runtime intrusion signal from the estate's OWN CrowdSec (already
 * running on the box), the sibling of vuln-scan and secret-scan and the same
 * estate-own, estate-only scoping. It reads CrowdSec READ-ONLY: the LAPI HTTP
 * endpoint with a read-only bouncer key (CROWDSEC_LAPI_URL + CROWDSEC_BOUNCER_KEY),
 * falling back to `cscli ... -o json` when the binary/socket is reachable. It reads
 * active decisions (blocked source IPs, scenario, origin, duration) and recent
 * alerts (scenario, source, count). Cannot reach CrowdSec means an honest
 * "unavailable" - never "clean" and never a fabricated count.
 *
 * Scope discipline: this is assessment plus HIGH-SIGNAL indicators plus alerting,
 * NOT a SIEM. It produces a real threats-blocked-24h count and a SMALL number of
 * summarised indicators with evidence (never one finding per IP), and it NEVER
 * asserts "you were hacked" - a blocked probe is a block, surfaced with evidence.
 *
 * Findings are recorded as ESTATE-ONLY insights (entityType "platform", entityId
 * orgId), so they surface in the estate Argus / index / report and never in a
 * client view. The control mapping is routed through the shared control-map
 * (finding type "intrusion"). The posture score is unchanged by crowdsec (it is a
 * separate detection dimension, no score input), exactly like SCA.
 *
 * PII/data: attacker SOURCE IPs are fine to show; internal host IPs, secrets and
 * the LAPI key are never placed in any finding, log or deliverable.
 */

export const CROWDSEC_AGENT = "crowdsec";

export type CrowdsecDecision = { sourceIp: string; scenario: string; origin: string; duration: string; type: string };
export type CrowdsecAlert = { scenario: string; sourceIp: string; createdAt: Date | null; eventsCount: number };

export type CrowdsecIndicator = {
  key: string; // stable dedupe key, so an unchanged indicator never re-alerts
  title: string;
  severity: Severity;
  scenarios: string[];
  blocked24h: number;
  evidence: string; // safe, summarised evidence (scenario counts, sample source IPs)
};

// The honest outcome, never conflating clean with unreachable:
//   found       - reachable, active decisions and/or blocks in the last 24h
//   clean       - reachable, no active decisions and no blocks in the last 24h
//   unavailable - CrowdSec could not be reached (no LAPI, no cscli)
export type CrowdsecStatus = "found" | "clean" | "unavailable";

// The origin and scenario breakdown of the active decisions, derived purely from the
// decisions already fetched (no new fetch, no new env or network path). The meaningful
// split is community-intel (CAPI community blocklist pre-blocks) versus locally-generated
// detections on this host (origin crowdsec or cscli). Only the local detections carry
// severity; community/CAPI pre-blocks are operational signal, never risk.
export type CrowdsecBreakdown = {
  total: number; // total active decisions (the existing count)
  community: number; // origin CAPI: community blocklist pre-blocks (intel)
  local: number; // origin crowdsec: the local engine's own detections on this host
  manual: number; // origin cscli: manual decisions
  other: number; // any other origin, grouped
  localDetections: number; // local + manual: the on-host detections that carry severity
  topScenarios: { scenario: string; count: number }[]; // top 5 scenarios by count
};

export type CrowdsecResult = {
  indicators: CrowdsecIndicator[];
  blocked24h: number;
  decisionCount: number;
  status: CrowdsecStatus;
  coverage: { reachable: boolean; source: string | null };
  breakdown: CrowdsecBreakdown | null; // null when unavailable (never fabricated)
};

const DAY_MS = 86_400_000;

export type CrowdsecOriginBucket = "community" | "local" | "manual" | "other";

// Bucket a decision's origin. CrowdSec origins: CAPI (the community blocklist pulled from
// the central API), crowdsec (the local engine's own scenario detections), cscli (a
// manual decision added on the box), and others (e.g. third-party lists). Pure.
export function originBucket(origin: string): CrowdsecOriginBucket {
  const o = (origin || "").toLowerCase();
  if (o === "capi") return "community";
  if (o === "crowdsec") return "local";
  if (o === "cscli") return "manual";
  return "other";
}

// A LOCAL DETECTION is one generated on this host (the local engine or a manual cscli
// decision), as opposed to a community blocklist pre-block (CAPI). Only these carry
// severity; a CAPI pre-block is community intel and never inflates risk. Pure.
export function isLocalDetection(origin: string): boolean {
  const b = originBucket(origin);
  return b === "local" || b === "manual";
}

// Bucket the active decisions by origin and by scenario. Everything is derived from the
// decisions already fetched. Pure and exported for testing.
export function bucketDecisions(decisions: CrowdsecDecision[]): CrowdsecBreakdown {
  let community = 0;
  let local = 0;
  let manual = 0;
  let other = 0;
  const scenarioCounts = new Map<string, number>();
  for (const d of decisions) {
    switch (originBucket(d.origin)) {
      case "community": community++; break;
      case "local": local++; break;
      case "manual": manual++; break;
      default: other++; break;
    }
    const sc = d.scenario || "unknown";
    scenarioCounts.set(sc, (scenarioCounts.get(sc) ?? 0) + 1);
  }
  const topScenarios = [...scenarioCounts.entries()]
    .map(([scenario, count]) => ({ scenario, count }))
    .sort((a, b) => b.count - a.count || a.scenario.localeCompare(b.scenario))
    .slice(0, 5);
  return { total: decisions.length, community, local, manual, other, localDetections: local + manual, topScenarios };
}

// The human-readable breakdown lines, derived from the bucketed decisions. Shared by the
// panel, the PDF and the PPTX so the three surfaces render the SAME honest breakdown.
// Pure and exported for testing. No em dashes.
export function crowdsecBreakdownLines(b: CrowdsecBreakdown): string[] {
  const lines: string[] = [];
  lines.push(`${b.total} active decision${b.total === 1 ? "" : "s"} total.`);
  const localPart = b.localDetections === 0
    ? "0 local detections (the healthy expected state: nothing on this host has tripped a local scenario)"
    : `${b.localDetections} local detection${b.localDetections === 1 ? "" : "s"} (the meaningful signal: a scenario tripped on this host)`;
  const otherPart = b.other > 0 ? `, ${b.other} other origin` : "";
  lines.push(`Origin: ${b.community} community blocklist pre-block${b.community === 1 ? "" : "s"} (intel), ${localPart}${otherPart}.`);
  if (b.topScenarios.length) {
    lines.push(`Top scenarios: ${b.topScenarios.map((s) => `${s.scenario} (${s.count})`).join(", ")}.`);
  }
  lines.push(b.localDetections === 0
    ? "The community total is operational signal, not risk. With 0 local detections there is no noteworthy local signal and no severity is added."
    : "The community total is operational signal, not risk; the non-zero local-detection count is the noteworthy signal and carries real severity.");
  return lines;
}

// Scenario classes CrowdSec reports that we treat as notably higher signal, so a
// summary can flag them. Deterministic, by the scenario string only.
function scenarioSeverity(scenarios: string[], blocked24h: number): Severity {
  const s = scenarios.join(" ").toLowerCase();
  if (/exploit|rce|cve-|log4j|shellshock|sql[\s_-]?inj|webshell/.test(s)) return "high";
  if (/(ssh|http|ftp|smtp)[\s_-]?bf|bruteforce|brute[\s_-]?force|credential|bf$/.test(s)) return blocked24h >= 10 ? "high" : "medium";
  if (/probing|scan|crawl|bad[\s_-]?user[\s_-]?agent|enumerat/.test(s)) return "medium";
  return blocked24h >= 25 ? "high" : "medium";
}

// Notable scenario classes that warrant being flagged individually (still summary
// level, capped). Returns a short human label or null.
function notableScenarioLabel(scenario: string): string | null {
  const s = scenario.toLowerCase();
  if (/exploit|rce|cve-|log4j|shellshock|webshell|sql[\s_-]?inj/.test(s)) return "exploitation attempt";
  if (/(ssh|http|ftp|smtp)[\s_-]?bf|bruteforce|brute[\s_-]?force|credential/.test(s)) return "credential brute-force";
  return null;
}

function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

// Parse CrowdSec decisions JSON (LAPI /v1/decisions, or `cscli decisions list -o
// json`). LAPI returns `null` (not []) when there are no active decisions, so a
// null/empty body is a valid "no decisions" result, not a parse failure. Pure and
// exported so the mapping is tested against representative output without CrowdSec.
export function parseDecisions(raw: string | null): CrowdsecDecision[] {
  if (raw == null) return [];
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (data == null) return [];
  if (!Array.isArray(data)) return [];
  const out: CrowdsecDecision[] = [];
  for (const dRaw of data) {
    const d = obj(dRaw);
    if (!d) continue;
    const sourceIp = str(d.value);
    if (!sourceIp) continue;
    out.push({
      sourceIp,
      scenario: str(d.scenario) || "unknown",
      origin: str(d.origin) || "crowdsec",
      duration: str(d.duration),
      type: str(d.type) || "ban",
    });
  }
  return out;
}

// Parse CrowdSec alerts JSON (LAPI /v1/alerts, or `cscli alerts list -o json`).
// Each alert carries its scenario, a source (scope/value), a created_at and an
// events count. Pure and exported for testing.
export function parseAlerts(raw: string | null): CrowdsecAlert[] {
  if (raw == null) return [];
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const out: CrowdsecAlert[] = [];
  for (const aRaw of data) {
    const a = obj(aRaw);
    if (!a) continue;
    const source = obj(a.source);
    const sourceIp = source ? str(source.value) : str(a.source_ip);
    const created = str(a.created_at);
    const createdAt = created ? new Date(created) : null;
    const ec = a.events_count;
    out.push({
      scenario: str(a.scenario) || "unknown",
      sourceIp,
      createdAt: createdAt && !Number.isNaN(createdAt.getTime()) ? createdAt : null,
      eventsCount: typeof ec === "number" ? ec : 0,
    });
  }
  return out;
}

// Build the small set of high-signal indicators from real decisions and alerts.
// One summary indicator (the headline), plus up to two flagged notable scenario
// classes. Never one finding per IP. Pure and exported for testing.
export function buildIndicators(decisions: CrowdsecDecision[], alerts: CrowdsecAlert[], now = Date.now()): { indicators: CrowdsecIndicator[]; blocked24h: number } {
  const recent = alerts.filter((a) => a.createdAt != null && now - a.createdAt.getTime() <= DAY_MS);
  // Real threats-blocked-24h: unique attacker source IPs blocked in the last 24h.
  // When alerts carry no timestamps but decisions exist, fall back to the active
  // ban set (honestly the current blocks, not a fabricated 24h figure).
  const blockedIps = new Set(recent.map((a) => a.sourceIp).filter(Boolean));
  const blocked24h = blockedIps.size > 0 ? blockedIps.size : alerts.length === 0 ? new Set(decisions.map((d) => d.sourceIp)).size : 0;

  if (decisions.length === 0 && recent.length === 0) return { indicators: [], blocked24h: 0 };

  // ONE source of truth: the origin/scenario breakdown of the SAME decisions every
  // surface reads. Every crowdsec number (the operational headline, the coverage line,
  // the panel, the PDF and the PPTX) is stated from THIS breakdown, so two surfaces can
  // never show different counts and community is never framed two ways.
  const breakdown = bucketDecisions(decisions);
  const scenarioSet = [...new Set([...recent.map((a) => a.scenario), ...decisions.map((d) => d.scenario)].filter(Boolean))];
  const sampleIps = [...new Set([...recent.map((a) => a.sourceIp), ...decisions.map((d) => d.sourceIp)].filter(Boolean))].slice(0, 5);
  const split = `${breakdown.community} community blocklist pre-block${breakdown.community === 1 ? "" : "s"} (intel), ${breakdown.localDetections} local detection${breakdown.localDetections === 1 ? "" : "s"}`;
  const topScenarios = breakdown.topScenarios.length ? breakdown.topScenarios.map((s) => `${s.scenario} (${s.count})`).join(", ") : "n/a";

  // The blocked-volume headline is INFORMATIONAL intel, not an exposure: on a
  // default-drop host this is the IPS successfully eating background traffic, a
  // positive operational signal. It is "info" severity so it never lands in the risk
  // or high tiles, and it states the one breakdown (total active decisions and the
  // community-versus-local split) that every other crowdsec surface states too. The
  // genuinely actionable scenario classes are flagged separately, below, at a real
  // severity, and ONLY from local detections (community never carries severity).
  const summary: CrowdsecIndicator = {
    key: "crowdsec:summary",
    title: `CrowdSec blocked ${breakdown.total} source IP${breakdown.total === 1 ? "" : "s"}: ${split}`,
    severity: "info",
    scenarios: scenarioSet,
    blocked24h,
    evidence: `${breakdown.total} active decision${breakdown.total === 1 ? "" : "s"} across ${scenarioSet.length} scenario${scenarioSet.length === 1 ? "" : "s"}. Origin split: ${split}. Top scenarios: ${topScenarios}. Sample source IPs: ${sampleIps.join(", ") || "n/a"}. Detection only; a blocked probe is a block, not a confirmed breach.`,
  };
  const indicators: CrowdsecIndicator[] = [summary];

  // Flag up to two notable scenario classes (exploitation, brute-force), still
  // summarised (a count per class), never per IP. ONLY local detections (the local
  // engine's own detections and manual cscli decisions) are considered: a community
  // blocklist pre-block (origin CAPI) is intel, never an exposure, and the alerts feed
  // is not origin-attributable, so neither may produce a severity-bearing indicator.
  // Severity comes ONLY from local crowdsec/cscli detections (Part A, one statement):
  // a 0-local, all-community read raises no risk finding at all.
  const localDecisions = decisions.filter((d) => isLocalDetection(d.origin));
  const flagged = new Map<string, { ips: Set<string>; scenarios: Set<string> }>();
  for (const a of localDecisions.map((d) => ({ scenario: d.scenario, sourceIp: d.sourceIp }))) {
    const label = notableScenarioLabel(a.scenario);
    if (!label) continue;
    if (!flagged.has(label)) flagged.set(label, { ips: new Set(), scenarios: new Set() });
    const g = flagged.get(label)!;
    if (a.sourceIp) g.ips.add(a.sourceIp);
    g.scenarios.add(a.scenario);
  }
  for (const [label, g] of [...flagged.entries()].slice(0, 2)) {
    // The actionable scenario classes keep a REAL, calibrated severity: an
    // exploitation scenario targeting our own services is high; a brute-force class is
    // high/medium by volume. This is the genuinely actionable signal, distinct from
    // the informational blocked-volume headline above.
    indicators.push({
      key: `crowdsec:${label.replace(/\s+/g, "-")}`,
      title: `CrowdSec flagged ${label}: ${g.ips.size} source IP${g.ips.size === 1 ? "" : "s"}`,
      severity: scenarioSeverity([...g.scenarios], g.ips.size),
      scenarios: [...g.scenarios],
      blocked24h: g.ips.size,
      evidence: `Scenario class "${label}" across ${[...g.scenarios].slice(0, 3).join(", ")}. Surfaced with evidence; not a confirmed compromise.`,
    });
  }

  return { indicators, blocked24h };
}

// Default LAPI fetcher: a read-only GET against the configured endpoint with the
// read-only bouncer key. Never throws; returns null when CrowdSec is unreachable or
// not configured (so the status resolves to unavailable, never clean).
function lapiFetch(path: string): Promise<string | null> {
  const base = process.env.CROWDSEC_LAPI_URL;
  const key = process.env.CROWDSEC_BOUNCER_KEY;
  if (!base || !key) return Promise.resolve(null);
  return fetch(`${base.replace(/\/$/, "")}${path}`, {
    method: "GET",
    headers: { "X-Api-Key": key, accept: "application/json" },
    signal: AbortSignal.timeout(8000),
  })
    .then((r) => (r.ok ? r.text() : null))
    .catch(() => null);
}

// Fallback cscli runner: read-only JSON listing. Never throws; null on any failure.
function cscli(args: string[]): Promise<string | null> {
  return new Promise((resolve) => {
    execFile("cscli", args, { timeout: 15_000, maxBuffer: 16 * 1024 * 1024 }, (err, stdout) => {
      resolve(err ? null : stdout || "");
    });
  });
}

export async function runCrowdsec(
  orgId: string,
  opts: {
    fetchDecisions?: () => Promise<string | null>;
    fetchAlerts?: () => Promise<string | null>;
    skip?: boolean;
    now?: number;
  } = {}
): Promise<CrowdsecResult> {
  const now = opts.now ?? Date.now();
  let source: string | null = null;
  let decisionsRaw: string | null = null;
  let alertsRaw: string | null = null;
  let reachable = false;

  if (!opts.skip) {
    if (opts.fetchDecisions || opts.fetchAlerts) {
      // Injected (tests).
      decisionsRaw = opts.fetchDecisions ? await opts.fetchDecisions() : null;
      alertsRaw = opts.fetchAlerts ? await opts.fetchAlerts() : null;
      reachable = decisionsRaw != null || alertsRaw != null;
      source = "injected";
    } else if (process.env.CROWDSEC_LAPI_URL && process.env.CROWDSEC_BOUNCER_KEY) {
      decisionsRaw = await lapiFetch("/v1/decisions");
      alertsRaw = await lapiFetch("/v1/alerts?since=24h");
      reachable = decisionsRaw != null || alertsRaw != null;
      if (reachable) source = "LAPI";
    }
    if (!reachable) {
      // Fall back to cscli (local socket) when the binary is present.
      const d = await cscli(["decisions", "list", "-o", "json", "--no-color"]);
      const a = await cscli(["alerts", "list", "--since", "24h", "-o", "json", "--no-color"]);
      if (d != null || a != null) {
        decisionsRaw = d;
        alertsRaw = a;
        reachable = true;
        source = "cscli";
      }
    }
  }

  if (!reachable) {
    await recordCrowdsecFindings(orgId, [], 0, 0, "unavailable", { reachable: false, source: null }, null);
    return { indicators: [], blocked24h: 0, decisionCount: 0, status: "unavailable", coverage: { reachable: false, source: null }, breakdown: null };
  }

  const decisions = parseDecisions(decisionsRaw);
  const alerts = parseAlerts(alertsRaw);
  const { indicators, blocked24h } = buildIndicators(decisions, alerts, now);
  // The origin/scenario breakdown of the SAME decisions, for the panel and the report.
  const breakdown = bucketDecisions(decisions);
  const status: CrowdsecStatus = indicators.length > 0 ? "found" : "clean";

  await recordCrowdsecFindings(orgId, indicators, blocked24h, decisions.length, status, { reachable: true, source }, breakdown);
  return { indicators, blocked24h, decisionCount: decisions.length, status, coverage: { reachable: true, source }, breakdown };
}

// Record the current crowdsec indicators as estate-only insights and a coverage
// event. Supersedes the prior crowdsec set first so a re-run reflects the current
// state (a NEW high-signal indicator alerts via createInsight -> notifyHighInsight;
// an unchanged one is superseded then re-created, but its dedupe is by content).
// Estate-only by construction (entityType "platform", entityId orgId). The control
// mapping is routed through the shared control-map (finding type "intrusion").
export async function recordCrowdsecFindings(
  orgId: string,
  indicators: CrowdsecIndicator[],
  blocked24h: number,
  decisionCount: number,
  status: CrowdsecStatus,
  coverage: { reachable: boolean; source: string | null },
  breakdown: CrowdsecBreakdown | null = null
): Promise<void> {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

  // The event is recorded FIRST so its id is the proof stored on any indicator the
  // Layer 2 verification loop resolves this sweep.
  const ev = await recordEvent({
    orgId,
    source: CROWDSEC_AGENT,
    type: "crowdsec.scanned",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status,
      reachable: coverage.reachable,
      readSource: coverage.source,
      blocked24h,
      decisionCount,
      indicatorCount: indicators.length,
      scenarios: [...new Set(indicators.flatMap((i) => i.scenarios))].slice(0, 12),
      // The origin/scenario breakdown of the active decisions (null when unavailable, so
      // never a fabricated breakdown).
      breakdown,
    },
  });

  const inputs: CapabilityFindingInput[] = indicators.map((ind) => {
    const isBlockedVolume = ind.key === "crowdsec:summary";
    const recommendation = isBlockedVolume
      ? clean(`Informational intel, a positive operational signal: CrowdSec is blocking these sources at the edge. On a default-drop host, blocked volume is expected background traffic the IPS is successfully eating, not an exposure and not an action item. ${ind.evidence} No action required for the volume itself; any genuinely actionable scenario class is flagged separately at a real severity.`)
      : clean(`Runtime intrusion signal from CrowdSec (detection, not a confirmed breach). ${ind.evidence} Review the blocked sources and scenarios; tune CrowdSec scenarios and confirm the bouncer is enforcing.`);
    return { title: clean(ind.title).slice(0, 200), severity: ind.severity, recommendation };
  });

  // A reachable CrowdSec read (the LAPI responded) is a scan that ran; an unreachable
  // read never resolves a prior indicator (no fabricated all-clear).
  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: CROWDSEC_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded crowdsec state for this org, or null when none has ever run.
// Drives the honest agent card and the threats-blocked tile: a reachable read
// (found or clean) reads "live"; an unreachable read reads "unavailable", never
// live and never a fabricated count.
export type CrowdsecStateInfo = { status: CrowdsecStatus; blocked24h: number; decisionCount: number; indicatorCount: number; breakdown: CrowdsecBreakdown | null; scannedAt: Date };

// Read back the persisted breakdown honestly: a payload from before this field existed
// (or any malformed value) degrades to null, never a fabricated breakdown.
function readBreakdown(v: unknown): CrowdsecBreakdown | null {
  const b = (v && typeof v === "object" && !Array.isArray(v) ? v : null) as Record<string, unknown> | null;
  if (!b) return null;
  const num = (x: unknown) => (typeof x === "number" ? x : 0);
  const top = Array.isArray(b.topScenarios)
    ? (b.topScenarios as unknown[])
        .map((s) => (s && typeof s === "object" ? (s as Record<string, unknown>) : null))
        .filter(Boolean)
        .map((s) => ({ scenario: String((s as Record<string, unknown>).scenario ?? ""), count: num((s as Record<string, unknown>).count) }))
        .filter((s) => s.scenario)
    : [];
  return {
    total: num(b.total),
    community: num(b.community),
    local: num(b.local),
    manual: num(b.manual),
    other: num(b.other),
    localDetections: num(b.localDetections),
    topScenarios: top,
  };
}

export async function crowdsecState(orgId: string): Promise<CrowdsecStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: CROWDSEC_AGENT, type: "crowdsec.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const blocked24h = typeof p.blocked24h === "number" ? p.blocked24h : 0;
  const decisionCount = typeof p.decisionCount === "number" ? p.decisionCount : 0;
  const indicatorCount = typeof p.indicatorCount === "number" ? p.indicatorCount : 0;
  const reachable = p.reachable === true;
  const status: CrowdsecStatus =
    p.status === "found" || p.status === "clean" || p.status === "unavailable"
      ? (p.status as CrowdsecStatus)
      : !reachable
        ? "unavailable"
        : indicatorCount > 0
          ? "found"
          : "clean";
  // The breakdown is only meaningful for a reachable read; never assert one when
  // unavailable.
  const breakdown = status === "unavailable" ? null : readBreakdown(p.breakdown);
  return { status, blocked24h, decisionCount, indicatorCount, breakdown, scannedAt: ev.createdAt };
}

export async function crowdsecHasRun(orgId: string): Promise<boolean> {
  const s = await crowdsecState(orgId);
  return s != null && s.status !== "unavailable";
}
