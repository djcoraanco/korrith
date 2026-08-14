import Anthropic from "@anthropic-ai/sdk";
import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { writeVersionLogEntry } from "@/lib/version-log";
import { createInsight, severityColor, supersedeOpenInsights, reconcileFindings, isSpeculativeHostAbsence, insightsForClient, insightsForEntity } from "@/lib/insights";
import { isSecurityFinding } from "@/lib/cyber";
import { createInitiative } from "@/lib/initiatives";
import { certWatchAgent } from "@/lib/agents/cert-watch";
import { runAgentInstance } from "@/lib/agents/run";
import { scanSitePosture } from "@/lib/agents/site-posture";
import { cdnProvider } from "@/lib/agents/cdn-ranges";
import { resetSweepChecks, setSweepCheck, getSweepChecks, type SweepCheck } from "@/lib/agents/sweep-status";
import { recordSweepRun, toSweepActor, sweepTerminal, type SweepTriggerType } from "@/lib/sweep-history";
import { recordLayer2Posture } from "@/lib/layer2-posture";
import { reVerifyDomain } from "@/lib/domain-verify";
import { runFailSoftPool, withTimeout } from "@/lib/concurrency";
import { capabilityConcurrency, reasoningTimeoutMs, capabilityTimeoutMs } from "@/lib/sweep-config";
import { logCapability, logReasoningStart, logReasoningDone } from "@/lib/sweep-log";
import { runVulnScan } from "@/lib/agents/vuln-scan";
import { runSbom } from "@/lib/agents/sbom";
import { runSast } from "@/lib/agents/sast";
import { runConfigPosture } from "@/lib/agents/config-posture";
import { runCloudPosture } from "@/lib/agents/cloud-posture";
import { runSecretScan } from "@/lib/agents/secret-scan";
import { runCrowdsec, crowdsecState } from "@/lib/agents/crowdsec";
import { runBackupVerify, backupVerifyState } from "@/lib/agents/backup-verify";
import { runIdentityAccess } from "@/lib/agents/identity-access";
import { runCryptoInventory } from "@/lib/agents/crypto-inventory";
import { runOsPatch, runOsEol } from "@/lib/agents/os-patch";
import { runHostMalware } from "@/lib/agents/host-malware";
import { runInfostealer } from "@/lib/agents/infostealer-artifacts";
import { runRansomwarePosture } from "@/lib/agents/ransomware-posture";
import { defaultInfostealerEvidence } from "@/lib/agents/deep-check-readers";
import { entraIdpConnector } from "@/lib/agents/idp-connector";
import { runCmsScan } from "@/lib/agents/cms-scan";
import { runSupplyChain } from "@/lib/agents/supply-chain";
import { runNucleiScan } from "@/lib/agents/nuclei-scan";
import { runEdgeDeviceScan } from "@/lib/agents/edge-device-scan";
import { runAttackSurfaceDiscovery } from "@/lib/agents/attack-surface-discovery";
import { runBreachExposure } from "@/lib/agents/breach-exposure";
import { runDeprecatedProtocolScan } from "@/lib/agents/deprecated-protocol-scan";
import { runApiSecurityScan } from "@/lib/agents/api-security-scan";
import { runBrandImpersonationScan } from "@/lib/agents/brand-impersonation-scan";
import { runAiBom } from "@/lib/agents/ai-bom";
import { estateAiSource, estateAiConfig, estateAiComponents, defaultAiBomOAuth } from "@/lib/agents/ai-bom-readers";

// A per-client in-flight guard so a sweep never stacks on itself: while a client
// sweep is running (manual or scheduled), a second request for that same client
// is refused rather than running a duplicate. In-process state, which suits the
// single app container the platform runs as.
const inFlightClientSweeps = new Set<string>();

// ---- Live activity (for the watchfloor) ------------------------------------
// Tracks whether argus-core is actively working right now and the real stage it
// is in, so the dashboard radar can reflect a live sweep and return to a calm
// idle when done. In-process state, which suits the single app container the
// platform runs as. The stages set below are the real steps the code is in.
let activeCount = 0;
let currentStage = "";
let activeSince = 0;

export function getArgusActivity(): { active: boolean; stage: string; since: number; checks: SweepCheck[] } {
  const base =
    activeCount > 0
      ? { active: true, stage: currentStage || "analyzing", since: activeSince }
      : { active: false, stage: "listening", since: 0 };
  // The live sweep action checklist (empty when no sweep has run this process).
  return { ...base, checks: getSweepChecks() };
}

function runBegin(stage: string) {
  if (activeCount === 0) activeSince = Date.now();
  activeCount += 1;
  currentStage = stage;
}
function runStage(stage: string) {
  currentStage = stage;
}
function runEnd() {
  activeCount = Math.max(0, activeCount - 1);
  if (activeCount === 0) currentStage = "";
}

// The deterministic scanning agents Argus runs when no reasoning key is set.
// argus-core is excluded here: it is the reasoning layer itself, so running it
// from this fallback would recurse.
const scanningAgents = [certWatchAgent];

/**
 * Argus, the intelligence layer. The sweep routine reads current platform state
 * for one org, asks the Anthropic API for a ranked list of insights, and stores
 * them as Insight records through the lifecycle. Server side only, org scoped.
 *
 * The Anthropic API key comes from the ANTHROPIC_API_KEY environment variable.
 * The model defaults to claude-opus-4-8 and can be overridden with ARGUS_MODEL.
 */

const ARGUS_MODEL = process.env.ARGUS_MODEL || "claude-opus-4-8";

type GeneratedInsight = {
  kind: "risk" | "action" | "opportunity";
  title: string;
  body: string;
  priority: number;
};

function kindToSeverity(kind: GeneratedInsight["kind"], priority: number): Severity {
  if (kind === "risk") return priority <= 1 ? "critical" : "high";
  if (kind === "action") return "medium";
  return "low";
}

// Read the slice of platform state Argus reasons over, scoped to the org.
async function gatherPlatformState(orgId: string) {
  const [org, clients, sites, recentLog, openInsights, recentRuns] = await Promise.all([
    prisma.org.findUnique({ where: { id: orgId } }),
    prisma.client.findMany({
      where: { orgId },
      include: { _count: { select: { sites: true } } },
      orderBy: { createdAt: "desc" },
      take: 100,
    }),
    prisma.site.findMany({
      where: { orgId },
      include: { domain: true },
      orderBy: { createdAt: "desc" },
      take: 200,
    }),
    prisma.versionLogEntry.findMany({ where: { orgId }, orderBy: { createdAt: "desc" }, take: 30 }),
    prisma.insight.findMany({
      where: { orgId, status: { in: ["open", "acknowledged"] } },
      orderBy: { createdAt: "desc" },
      take: 30,
    }),
    prisma.automationRun.findMany({ where: { orgId }, orderBy: { startedAt: "desc" }, take: 20 }),
  ]);

  return {
    org: org ? { name: org.name, type: org.type } : null,
    counts: { clients: clients.length, sites: sites.length, openInsights: openInsights.length },
    clients: clients.map((c) => ({ name: c.name, status: c.status, siteCount: c._count.sites })),
    sites: sites.map((s) => ({ name: s.name, domain: s.domain?.name ?? null, status: s.status })),
    recentVersionLog: recentLog.map((e) => ({
      scope: e.scope,
      changeType: e.changeType,
      title: e.title,
      createdAt: e.createdAt.toISOString(),
    })),
    existingOpenInsights: openInsights.map((i) => ({ severity: i.severity, title: i.title })),
    recentAutomationRuns: recentRuns.map((r) => ({ workflow: r.workflow, status: r.status })),
  };
}

const SYSTEM_PROMPT = `You are Argus, the intelligence layer for the Korrith operations platform.
You read the current state of one operator's workspace and propose a ranked list of insights:
risks to address, next actions to take, and opportunities to pursue.

Rules:
- Ground every insight in the supplied state. Do not invent clients, sites, or events.
- Be internally consistent. Never contradict the state or another insight: if the
  state shows clients or sites with real grades, do not also claim the workspace
  is empty or that a client has no sites.
- Do not produce meta insights about the insight list itself (for example that
  onboarding items are stale or that the open count is dominated by old items).
- Prefer concrete, decision-ready insights over generic advice.
- Set priority from 1 (highest) to 5 (lowest).
- Do not duplicate an existing open insight unless materially new.
- Do NOT propose verifying, confirming, checking, or ensuring anything the scanners
  already determine: TLS, HTTPS, certificates, DNS hygiene, SPF/DKIM/DMARC, security
  headers, and exposed services are all graded by site-posture, cert-watch and
  crypto-probe, and domain ownership is owned by domain verification. Surface the
  graded RESULT only when it is actionable, never a task to re-check it.
- Do NOT propose generic platform filler: onboarding a site, "confirm protections /
  WAF / monitoring / alerting" for a site, or establishing monitoring. The platform
  already covers these; they are not decisions.
- A correlation across two or more signals or clients (for example exposed ports plus
  active exploitation, or a failed recovery alongside a new admin) IS valuable; surface
  those.
- Keep each title under 80 characters. Keep each body to two or three sentences.
- Do not use em dashes in any text you produce.`;

const INSIGHTS_SCHEMA = {
  type: "object",
  additionalProperties: false,
  properties: {
    insights: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        properties: {
          kind: { type: "string", enum: ["risk", "action", "opportunity"] },
          title: { type: "string" },
          body: { type: "string" },
          priority: { type: "integer", enum: [1, 2, 3, 4, 5] },
        },
        required: ["kind", "title", "body", "priority"],
      },
    },
  },
  required: ["insights"],
} as const;

// Suppress low-value Argus proposals so the stream stays high-signal: (a) proposals
// that merely restate a determination a SCANNER already makes (site-posture grades
// TLS and headers; crypto-probe assesses the certificate and transport), and (b)
// generic onboarding/coverage filler ("add and onboard a site", "confirm protections
// for the single active site") that the platform state and scanners already cover.
// Genuinely novel cross-signal correlations (e.g. an exposed-ports ransomware
// correlation across two clients) do not match and are kept. Pure and exported for
// testing.
export function isScannerDuplicateOrGeneric(title: string, body: string): boolean {
  const t = `${title} ${body}`.toLowerCase();
  // A SCANNER already DETERMINES these, so a proposal to verify/confirm/check/ensure
  // them is a restatement, never a decision. site-posture grades TLS, HTTPS, security
  // headers, DNS hygiene and exposed services; cert-watch and crypto-probe assess the
  // certificate and transport; domain-verify owns domain ownership.
  const verifyVerb = "(verify|confirm|check|ensure|review|validate|assess|establish|set ?up|enable|implement|harden|configure)";
  if (new RegExp(`\\b${verifyVerb}\\b[^.]{0,60}\\b(tls|https|ssl|certificate|cert)\\b`).test(t)) return true;
  // DNS hygiene / hardening and domain ownership (site-posture grades DNS; domain-verify
  // owns ownership), so "verify domain ownership and DNS hardening" is a restatement.
  if (new RegExp(`\\b${verifyVerb}\\b[^.]{0,60}\\b(dns|domain[- ]?(ownership|hardening|hygiene|verification)|spf|dkim|dmarc)\\b`).test(t)) return true;
  // Security headers and exposed services are graded by site-posture, so verifying or
  // confirming them is a restatement (a genuinely NOVEL cross-signal correlation of
  // exposed ports carries no verify verb and is kept).
  if (new RegExp(`\\b${verifyVerb}\\b[^.]{0,60}\\b(security headers?|exposed (services?|ports?)|open ports?|http security)\\b`).test(t)) return true;
  // Monitoring / protections / WAF / alerting setup is generic platform filler, not a
  // decision the operator needs Argus to surface ("confirm protections / WAF /
  // monitoring", "establish monitoring").
  if (new RegExp(`\\b${verifyVerb}\\b[^.]{0,60}\\b(monitoring|protections?|alerting|observability|waf|web application firewall|firewall|defenses?)\\b`).test(t)) return true;
  // Generic "add/onboard a site" coverage filler.
  if (/\b(add|onboard)\b[^.]{0,48}\b(a |one |at least one )?sites?\b/.test(t)) return true;
  // Site onboarding / coverage filler ("verify and document site coverage", "needs a
  // site", "document site coverage"): the platform state and scanners already track which
  // sites are onboarded, verified and scanned, so this is never a decision to surface. A
  // client that already has a verified scanned site has its coverage settled.
  if (/\b(verify|document|maintain|confirm|review|establish|ensure)\b[^.]{0,48}\bsite (coverage|onboarding|inventory)\b/.test(t)) return true;
  if (/\bsite coverage\b|\bneeds? (a |at least one )?site\b|\bonboard at least one site\b/.test(t)) return true;
  // Any "for the single / only / active / sole / one ... site" boilerplate, whatever the
  // verb: this is the single-site filler class (protections, WAF, monitoring, coverage)
  // the platform state and scanners already cover.
  if (/\bfor the (single|only|active|sole|one)\b[^.]{0,24}\bsites?\b/.test(t)) return true;
  if (/protections for the (single|only|active|one) (active )?site|confirm protections for/.test(t)) return true;
  return false;
}

// The single-statement CrowdSec discipline, applied to Argus reasoning: community
// blocklist pre-blocks (origin CAPI) are operational signal, NEVER an "attack". Only
// LOCAL detections (origin crowdsec/cscli) may be described as an active attack; with 0
// local detections, no Argus insight may assert one. This catches the "active attack" /
// "attack surge" framing. Pure and exported for testing.
const ATTACK_FRAMING_RE = /\b(active|ongoing|live|in[- ]progress)\s+(attack|exploitation|intrusion|breach)\b|\battack surge\b|\bunder (active |an )?attack\b|\bactive attack\b|\bbeing actively (attacked|exploited)\b|\bsurge in attacks?\b/i;
export function assertsActiveAttack(title: string, body: string): boolean {
  return ATTACK_FRAMING_RE.test(`${title} ${body}`);
}
// True when an insight frames community/CAPI data as an active attack: it asserts an
// active attack while there are 0 local CrowdSec detections (community pre-blocks only).
// The legitimate correlation (exposed DB ports plus no MFA is a real takeover path) does
// not assert an active attack and is kept; only the attack framing is suppressed.
export function framesCommunityDataAsAttack(title: string, body: string, localDetections: number): boolean {
  return localDetections <= 0 && assertsActiveAttack(title, body);
}

/**
 * Run one Argus sweep for an org: gather state, call the model, persist insights,
 * and record a Version Log entry. Fail soft if the key is missing.
 */
type SweepTrigger = {
  authorId?: string | null;
  authorName?: string | null;
  triggeredByType?: SweepTriggerType;
  triggeredByLabel?: string;
};

/**
 * Run an estate-wide Argus sweep and persist the sweep history record. The
 * reasoning work lives in the core; this wrapper records the run (estate scope)
 * once it completes, whichever path the core took.
 */
export async function runArgusInsights(orgId: string, actor: SweepTrigger = {}) {
  // The capability ids that failed soft this sweep (did not complete), collected by the core so the run is
  // finalized with a definitive terminal status in a finally that ALWAYS runs.
  const incomplete: string[] = [];
  let created: Awaited<ReturnType<typeof runArgusInsightsCore>> = [];
  let failureReason: string | null = null;
  try {
    created = await runArgusInsightsCore(orgId, actor, incomplete);
  } catch (e) {
    failureReason = e instanceof Error ? e.message.slice(0, 300) : "estate sweep failed";
    throw e;
  } finally {
    // Definitive terminal record, written even on the fail-soft and the hard-failure paths, so a run is
    // never left ambiguously open: completed, completed_incomplete (N capabilities did not finish), or failed.
    await recordSweepRun(orgId, { kind: "estate" }, toSweepActor(actor), sweepTerminal(incomplete, failureReason));
    // Persist the Layer 2 posture snapshot for this sweep so Layer 2 trends over time like Layer 1.
    await recordLayer2Posture(orgId, { kind: "estate" });
  }
  return created;
}

async function runArgusInsightsCore(
  orgId: string,
  actor: { authorId?: string | null; authorName?: string | null } = {},
  incomplete: string[] = []
) {
  // Reset the live sweep checklist and scan the estate's own domains (those linked
  // to the estate host) so an estate sweep runs the real Layer 1 checks, the same
  // as a client sweep. Then reconcile contradictions and near-duplicates from
  // prior sweeps (clearing already-open stale items and their linked approvals).
  resetSweepChecks();
  runBegin("scanning estate domains");
  try {
    const estateSites = (
      await prisma.site.findMany({ where: { orgId, assetId: { not: null } }, include: { domain: true, asset: true } })
    ).filter((s) => s.asset?.status === "estate-host" && s.domain);
    for (const s of estateSites) {
      try {
        if (s.domain) await reVerifyDomain(orgId, s.domain.id).catch(() => {});
        await scanSitePosture(orgId, s.id);
      } catch {
        // never let one estate domain break the sweep
      }
    }
    setSweepCheck("host", "done");
    // ---- Layer 2 capabilities (estate). The independent producers run through a BOUNDED pool so they
    // overlap instead of running strictly one after another, capped at capabilityConcurrency() so the heavy
    // scanners (Trivy / semgrep) do not thrash CPU/memory. Every capability still runs and records its
    // honest state for the estate; the bound only caps how many run AT ONCE, and each is fail-soft (one
    // capability failing never breaks the sweep) and timed for the structured log. The DEPENDENT tail
    // (ransomware-posture, then the coherence reconcile and the reasoning call) runs AFTER the pool because
    // it reads this sweep's findings. Per-capability honesty (estate-only, PII-minimized, secret-never-read,
    // honest-unavailable) is unchanged: it lives inside each runner.
    // Each capability carries its catalog id so a fail-soft this sweep can be recorded and surfaced as an
    // honest INCOMPLETE state on that capability's card (WS4), separate from clean / unavailable.
    const estateCap = (id: string, label: string, run: () => Promise<unknown>) => ({
      id,
      label,
      run: async () => {
        const t0 = Date.now();
        try { await run(); } finally { logCapability(orgId, "estate", label, Date.now() - t0); }
      },
    });
    const estateCaps = [
      estateCap("vuln-scan", "scanning own software (SCA)", () => runVulnScan(orgId)),
      estateCap("sbom", "inventorying own software (SBOM)", () => runSbom(orgId)),
      estateCap("sast", "scanning own source (SAST)", () => runSast(orgId)),
      estateCap("config-posture", "checking config posture (CIS)", () => runConfigPosture(orgId)),
      estateCap("cloud-posture", "assessing cloud posture (CSPM)", () => runCloudPosture(orgId, { kind: "estate" })),
      estateCap("secret-scan", "scanning own software (secrets)", () => runSecretScan(orgId)),
      estateCap("crowdsec", "reading runtime intrusion (CrowdSec)", () => runCrowdsec(orgId)),
      estateCap("identity-access", "assessing identity and access", () => runIdentityAccess(orgId, { idp: entraIdpConnector() })),
      estateCap("crypto-inventory", "inventorying cryptography", () => runCryptoInventory(orgId)),
      // os-patch then os-eol are coupled (the EOL context augments the base os-patch result), so they run as one task.
      estateCap("os-patch", "checking OS patch posture", async () => { await runOsPatch(orgId); await runOsEol(orgId, { kind: "estate" }); }),
      estateCap("host-malware", "reading host malware defence", () => runHostMalware(orgId)),
      estateCap("infostealer-artifacts", "detecting infostealer artifacts", () => runInfostealer(orgId, { evidence: () => defaultInfostealerEvidence() })),
      estateCap("cms-scan", "detecting outdated CMS components", () => runCmsScan(orgId)),
      estateCap("supply-chain", "inventorying third-party scripts", () => runSupplyChain(orgId)),
      estateCap("nuclei-scan", "running passive web templates", () => runNucleiScan(orgId)),
      estateCap("edge-device-scan", "fingerprinting edge appliances", () => runEdgeDeviceScan(orgId)),
      estateCap("deprecated-protocol-scan", "detecting deprecated protocols", () => runDeprecatedProtocolScan(orgId)),
      estateCap("api-security-scan", "assessing API surface", () => runApiSecurityScan(orgId)),
      estateCap("ai-bom", "detecting AI surface", () => runAiBom(orgId, { fetchSource: () => estateAiSource(), fetchConfig: () => estateAiConfig(), fetchAiComponents: () => estateAiComponents(), fetchOAuth: () => defaultAiBomOAuth() })),
      // backup-verify runs a real restore-into-scratch only on a daily cadence (heavier than a scan), never the prod DB.
      estateCap("backup-verify", "verifying recovery (backup-verify)", async () => {
        const last = await backupVerifyState(orgId);
        const dueMs = 24 * 3600_000;
        if (!last || Date.now() - last.verifiedAt.getTime() >= dueMs) await runBackupVerify(orgId);
      }),
    ];
    const estatePool = await runFailSoftPool(estateCaps, capabilityConcurrency(), (label) => runStage(label), capabilityTimeoutMs());
    incomplete.push(...estatePool.failed);

    // Dependent tail: ransomware-resilience POSTURE composes the real exposure graph and the real host
    // signals, so it runs AFTER the graph-populating Layer 2 agents above. Anti-FUD: honest-empty when
    // nothing real is present. Best effort, never breaks the sweep.
    runStage("assessing ransomware-resilience posture");
    {
      const t0 = Date.now();
      try { await runRansomwarePosture(orgId, { kind: "estate" }); } catch { incomplete.push("ransomware-posture"); }
      logCapability(orgId, "estate", "assessing ransomware-resilience posture", Date.now() - t0);
    }
    setSweepCheck("coherence", "running");
    runStage("coherence reconcile");
    await reconcileFindings(orgId);
    setSweepCheck("coherence", "done");
  } finally {
    runEnd();
  }

  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    // Fail soft: with no reasoning key, run the deterministic agents instead of
    // erroring. They produce real events and findings without the model.
    let events = 0;
    let raised = 0;
    runBegin("running checks");
    try {
      for (const agent of scanningAgents) {
        const r = await runAgentInstance(agent, orgId);
        events += r.events;
        raised += r.insights;
      }
      runStage("recording findings");
    } finally {
      runEnd();
    }
    await writeVersionLogEntry({
      orgId,
      authorType: "argus",
      authorId: actor.authorId ?? null,
      authorName: actor.authorName ?? "Argus",
      scope: "platform",
      targetType: "module",
      targetId: "argus",
      targetLabel: "Argus",
      changeType: "patch",
      title: "Argus ran its agents",
      description: `No reasoning key set, so Argus ran its agents directly: ${events} events, ${raised} insights.`,
    });
    return [];
  }

  // Mark the start of this sweep so prior platform snapshots can be superseded.
  const sweepStart = new Date();
  runBegin("reading platform state");
  // The per-scope reasoning call is BOUNDED by a timeout and fail-soft: a slow or hung model call reads
  // honest-incomplete (the Layer 2 findings already recorded this sweep persist) and the sweep continues
  // rather than stalling the whole run. Never a fabricated ranking. The AbortSignal actually cancels the
  // request on timeout, and withTimeout is the hard wall-clock bound.
  let generated: GeneratedInsight[] = [];
  const reasonStart = Date.now();
  let reasoningOutcome = "ok";
  logReasoningStart(orgId, "estate");
  try {
    const state = await gatherPlatformState(orgId);
    const client = new Anthropic({ apiKey });

    runStage("ranking risks");
    const timeoutMs = reasoningTimeoutMs();
    const message = await withTimeout(
      client.messages.create(
        {
          model: ARGUS_MODEL,
          max_tokens: 4000,
          thinking: { type: "adaptive" },
          system: SYSTEM_PROMPT,
          output_config: { format: { type: "json_schema", schema: INSIGHTS_SCHEMA } },
          messages: [
            {
              role: "user",
              content: `Here is the current platform state as JSON. Produce a ranked list of insights.\n\n${JSON.stringify(
                state,
                null,
                2
              )}`,
            },
          ],
        },
        { signal: AbortSignal.timeout(timeoutMs) }
      ),
      timeoutMs,
      "estate reasoning"
    );

    const text = message.content.find((b) => b.type === "text");
    const raw = text && "text" in text ? text.text : "{}";
    let parsed: { insights?: GeneratedInsight[] };
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = { insights: [] };
    }
    // Suppress the speculative host-absence / monitoring-absence family at
    // generation: for an external assessment these are an honest n/a, not a HIGH
    // proposal, so they never reach the insight or approvals stream.
    // The single-statement CrowdSec discipline: read this sweep's local-detection count
    // so any "active attack" framing derived from community/CAPI pre-blocks (0 local) is
    // suppressed. A null/unavailable read is treated as 0 local (no attack may be asserted).
    const localDetections = (await crowdsecState(orgId))?.breakdown?.localDetections ?? 0;
    generated = (parsed.insights ?? [])
      .filter((i) => i.kind && i.title && i.body)
      .filter((i) => !isSpeculativeHostAbsence(i.title, i.body))
      // (a) drop proposals that duplicate a scanner determination or are generic filler.
      .filter((i) => !isScannerDuplicateOrGeneric(i.title, i.body))
      // (b) strip any "active attack" framing built on community/CAPI data (0 local detections).
      .filter((i) => !framesCommunityDataAsAttack(i.title, i.body, localDetections));
  } catch {
    // Fail-soft: a slow / hung / errored reasoning call reads honest-incomplete; the Layer 2 findings
    // already recorded this sweep persist and the sweep continues. Never a fabricated ranking.
    reasoningOutcome = "incomplete";
    incomplete.push("argus-core");
    generated = [];
  } finally {
    runEnd();
    logReasoningDone(orgId, "estate", Date.now() - reasonStart, reasoningOutcome);
  }

  const created = [];
  runBegin("recording insights");
  try {
    // (b) Signature dedup so the same proposal does not regenerate every sweep. A
    // proposal signature (its normalized title) already raised in this org recently,
    // in ANY state, is not re-created: a stable proposal stays the SAME open row
    // across sweeps instead of being superseded and re-created each sweep (the churn
    // that filled the approvals queue with auto-superseded duplicates), and a proposal
    // already decided or superseded is not regenerated.
    const normTitle = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim().slice(0, 140);
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 3600_000);
    const prior = await prisma.insight.findMany({
      where: { orgId, sourceAgent: "argus-core", entityType: "platform", createdAt: { gte: thirtyDaysAgo } },
      select: { id: true, title: true, status: true, createdAt: true },
    });
    const priorTitles = new Set(prior.map((i) => normTitle(i.title))); // seen before, any state
    const generatedTitles = new Set(generated.map((g) => normTitle(g.title)));

    // Grounding spine: a platform reasoning insight that asserts a RISK records the real open
    // security findings it reasons over (its derivedFrom). If there is no backing finding at
    // all, Argus does not assert the risk (honest state, never an ungrounded claim).
    const openSecurityIds = (await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select: { id: true, title: true, sourceAgent: true, recommendation: true, entityType: true } }))
      .filter((i) => isSecurityFinding(i))
      .map((i) => i.id);

    for (const g of generated) {
      // Already raised before (open, or previously decided/superseded): do not
      // regenerate. The existing row, if still open, persists unchanged.
      if (priorTitles.has(normTitle(g.title))) continue;
      const severity = kindToSeverity(g.kind, g.priority || 3);
      const riskClass = severity === "high" || severity === "critical";
      const derivedFrom = riskClass ? openSecurityIds : [];
      // Never assert an ungrounded risk: a risk-class insight with no backing finding is dropped.
      if (riskClass && derivedFrom.length === 0) continue;
      created.push(
        await createInsight({
          orgId,
          title: g.title.slice(0, 200),
          severity,
          sourceAgent: "argus-core",
          entityType: "platform",
          entityId: orgId,
          recommendation: g.body,
          derivedFrom,
          actorType: "argus",
          actorId: actor.authorId ?? null,
        })
      );
    }

    // Supersede ONLY the open proposals the model no longer makes (genuinely stale),
    // dismissing their approvals; the stable, still-proposed ones are left as the same
    // open row rather than churned. cert-watch and site-posture entity insights are
    // untouched (different sourceAgent/entityType).
    const stale = prior.filter((i) => (i.status === "open" || i.status === "acknowledged") && !generatedTitles.has(normTitle(i.title)) && i.createdAt < sweepStart);
    for (const s of stale) {
      await supersedeOpenInsights(
        orgId,
        { sourceAgent: "argus-core", entityType: "platform", titleContains: s.title.slice(0, 80) },
        "superseded: Argus no longer proposes this on the current state"
      );
    }
  } finally {
    runEnd();
  }

  // Collapse this sweep's fresh set against what was already open so the result
  // is the current distinct set, not a running total. Idempotent on a no-op sweep.
  await reconcileFindings(orgId);

  if (created.length === 0) return [];

  await writeVersionLogEntry({
    orgId,
    authorType: "argus",
    authorId: actor.authorId ?? null,
    authorName: actor.authorName ?? "Argus",
    scope: "platform",
    targetType: "module",
    targetId: "argus",
    targetLabel: "Argus",
    changeType: "minor",
    title: `Argus produced ${created.length} new insights`,
    description: "Argus read platform state and generated a ranked set of insights.",
  });

  return created;
}

// ---- Proactive, event-driven analysis --------------------------------------
// When a real spine event happens (a client created, a site registered, an asset
// added or changed), argus-core runs a reasoning pass scoped to that entity and
// raises a real insight about its posture and missing protections. Triggered
// only by real mutations; nothing here is synthetic.

type EntityKind = "client" | "site" | "asset";

const ENTITY_SYSTEM_PROMPT = `You are Argus, reacting to a single change in an operator's estate.
You are given the real state of one entity that was just created or changed.
Produce one or two specific insights about its security posture and any missing
protections, grounded only in the supplied state. Do not invent facts. Set
priority from 1 (highest) to 5. Keep titles under 80 characters and bodies to two
or three sentences. Do not use em dashes.`;

async function gatherEntityState(orgId: string, kind: EntityKind, id: string) {
  if (kind === "client") {
    const c = await prisma.client.findFirst({
      where: { id, orgId },
      include: { sites: { include: { domain: true } } },
    });
    if (!c) return null;
    return {
      name: c.name,
      state: {
        kind: "client" as const,
        name: c.name,
        status: c.status,
        siteCount: c.sites.length,
        sites: c.sites.map((s) => ({ name: s.name, status: s.status, domain: s.domain?.name ?? null })),
      },
    };
  }
  if (kind === "site") {
    const s = await prisma.site.findFirst({
      where: { id, orgId },
      include: { domain: true, client: true, asset: true },
    });
    if (!s) return null;
    // Proxy awareness: read the IP a posture scan captured and see whether it is a
    // CDN or proxy edge. A proxy-fronted domain's edge IP is not its origin, so we
    // never treat it as host-linkable nor raise a "no host assigned" finding from
    // it. IP-based host linkage only applies to our own estate infrastructure.
    const ev = await prisma.event.findFirst({
      where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: s.id },
      orderBy: { createdAt: "desc" },
      select: { payload: true },
    });
    const ip = ev && ev.payload && typeof ev.payload === "object" && !Array.isArray(ev.payload) ? (ev.payload as Record<string, unknown>).ip : null;
    const proxiedBy = cdnProvider(typeof ip === "string" ? ip : null);
    return {
      name: s.name,
      state: {
        kind: "site" as const,
        name: s.name,
        status: s.status,
        domain: s.domain?.name ?? null,
        client: s.client?.name ?? null,
        host: s.asset?.name ?? null,
        proxiedBy,
      },
    };
  }
  const a = await prisma.asset.findFirst({ where: { id, orgId }, include: { sites: true } });
  if (!a) return null;
  return {
    name: a.name,
    state: { kind: "asset" as const, name: a.name, assetKind: a.kind, provider: a.provider ?? null, siteCount: a.sites.length },
  };
}

type EntityState = NonNullable<Awaited<ReturnType<typeof gatherEntityState>>>["state"];

async function raiseEntityInsight(
  orgId: string,
  kind: EntityKind,
  id: string,
  actor: { authorId?: string | null },
  title: string,
  recommendation: string,
  severity: Severity,
  withInitiative: boolean,
  derivedFrom: string[] = []
) {
  const insight = await createInsight({
    orgId,
    title: title.slice(0, 200),
    severity,
    sourceAgent: "argus-core",
    entityType: kind,
    entityId: id,
    recommendation,
    derivedFrom,
    actorType: "argus",
    actorId: actor.authorId ?? null,
  });
  if (withInitiative) {
    await createInitiative({
      orgId,
      title: `Address: ${title}`.slice(0, 200),
      proposedAction: recommendation,
      severity,
      sourceAgent: "argus-core",
      insightId: insight.id,
      // The remediation initiative resolves the same backing findings the insight reasons over.
      derivedFrom,
      actorType: "argus",
    });
  }
  return insight;
}

// Grounded findings from the real entity state, used when no reasoning key is
// set or when the model returns nothing. Every statement is derived from real
// fields, never invented.
async function deterministicEntityInsights(
  orgId: string,
  kind: EntityKind,
  id: string,
  name: string,
  state: EntityState,
  actor: { authorId?: string | null }
) {
  const created = [];
  if (state.kind === "client") {
    if (state.siteCount === 0) {
      created.push(
        await raiseEntityInsight(orgId, kind, id, actor, `New client ${name} has no sites yet`, `Register ${name}'s web properties so cert-watch and Argus can monitor them. No sites are under watch yet.`, "low", false)
      );
    } else {
      const noDomain = state.sites.filter((s) => !s.domain).length;
      if (noDomain > 0) {
        created.push(
          await raiseEntityInsight(orgId, kind, id, actor, `${name} has ${noDomain} site(s) without a domain`, `Add domains to ${name}'s sites so TLS certificate monitoring can run. ${noDomain} site(s) have no domain on record.`, "medium", true)
        );
      } else {
        created.push(
          await raiseEntityInsight(orgId, kind, id, actor, `${name} onboarded with monitored sites`, `${name} has ${state.siteCount} site(s) with domains. cert-watch will check their certificates on the next run.`, "info", false)
        );
      }
    }
  } else if (state.kind === "site") {
    if (!state.domain) {
      created.push(
        await raiseEntityInsight(orgId, kind, id, actor, `Site ${name} has no domain on record`, `Add a domain to ${name}. Without one, TLS and certificate monitoring cannot run for this site.`, "medium", true)
      );
    } else if (!state.host && !state.proxiedBy) {
      // Only raise the host-linkage finding when the origin IP is meaningful. A
      // proxy or CDN fronted domain (handled below) is skipped: its edge IP is not
      // the origin, so "no assigned host" would be a false finding. The honest
      // "Layer 2 not connected" host state is shown on the page and report instead.
      created.push(
        await raiseEntityInsight(orgId, kind, id, actor, `Site ${name} has no assigned host`, `${name} (${state.domain}) has no assigned host, so its host posture (firewall, malware, backups) cannot be verified. If it runs on our own estate VPS behind a proxy or CDN, where IP auto-match cannot confirm the host, assign it to the estate host to link its real posture.`, "low", false)
      );
    } else if (!state.host && state.proxiedBy) {
      // Proxy fronted: no false host finding. Nothing is raised; host posture reads
      // as the honest Layer 2 not-connected state from the real posture data.
    } else {
      created.push(
        await raiseEntityInsight(orgId, kind, id, actor, `Site ${name} registered with full coverage`, `${name} (${state.domain}) is linked to ${state.host}. cert-watch will monitor its TLS certificate on the next run.`, "info", false)
      );
    }
  } else {
    created.push(
      await raiseEntityInsight(orgId, kind, id, actor, `Host ${name} added`, `${name} is registered. Today only certificate monitoring runs, per domain; host-level scanning agents are not yet enabled for this asset.`, "low", false)
    );
  }
  return created;
}

async function modelEntityInsights(
  orgId: string,
  kind: EntityKind,
  id: string,
  name: string,
  state: EntityState,
  actor: { authorId?: string | null }
) {
  // The per-entity reasoning call is BOUNDED by a timeout and fail-soft: a slow / hung / errored model call
  // reads honest-incomplete (no entity insight this run) and the sweep continues, never a fabricated ranking.
  const reasonScope = `${kind}:${name}`;
  const reasonStart = Date.now();
  logReasoningStart(orgId, reasonScope);
  let message;
  try {
    const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY as string });
    const timeoutMs = reasoningTimeoutMs();
    message = await withTimeout(
      client.messages.create(
        {
          model: ARGUS_MODEL,
          max_tokens: 1500,
          thinking: { type: "adaptive" },
          system: ENTITY_SYSTEM_PROMPT,
          output_config: { format: { type: "json_schema", schema: INSIGHTS_SCHEMA } },
          messages: [
            {
              role: "user",
              content: `A ${kind} named "${name}" was just created or changed. Its real state is below. Identify its security posture and any missing protections.\n\n${JSON.stringify(
                state,
                null,
                2
              )}`,
            },
          ],
        },
        { signal: AbortSignal.timeout(timeoutMs) }
      ),
      timeoutMs,
      `${kind} reasoning`
    );
  } catch {
    logReasoningDone(orgId, reasonScope, Date.now() - reasonStart, "incomplete");
    return [];
  }
  const text = message.content.find((b) => b.type === "text");
  const raw = text && "text" in text ? text.text : "{}";
  let parsed: { insights?: GeneratedInsight[] };
  try {
    parsed = JSON.parse(raw);
  } catch {
    parsed = { insights: [] };
  }
  // Same discipline for the per-entity reasoning: drop onboarding/coverage filler and any
  // community-data "active attack" framing (0 local detections), so an entity analysis
  // never raises "needs a site" / "verify coverage" or calls community pre-blocks an attack.
  const localDetections = (await crowdsecState(orgId))?.breakdown?.localDetections ?? 0;
  const generated = (parsed.insights ?? [])
    .filter((i) => i.kind && i.title && i.body)
    .filter((i) => !isSpeculativeHostAbsence(i.title, i.body))
    .filter((i) => !isScannerDuplicateOrGeneric(i.title, i.body))
    .filter((i) => !framesCommunityDataAsAttack(i.title, i.body, localDetections))
    .slice(0, 2);
  // Grounding spine: a risk-class entity insight records the entity's own open security
  // findings (its derivedFrom); with no backing finding, Argus does not assert the risk.
  const entityOpen =
    kind === "client"
      ? await insightsForClient(orgId, id, (await prisma.site.findMany({ where: { orgId, clientId: id }, select: { id: true } })).map((s) => s.id))
      : await insightsForEntity(orgId, kind, id);
  const entityFindingIds = entityOpen.filter((i) => isSecurityFinding(i)).map((i) => i.id);
  const created = [];
  for (const g of generated) {
    const withInitiative = g.kind === "risk" || g.kind === "action";
    const severity = kindToSeverity(g.kind, g.priority || 3);
    const riskClass = severity === "high" || severity === "critical";
    const derivedFrom = riskClass ? entityFindingIds : [];
    if (riskClass && derivedFrom.length === 0) continue;
    created.push(
      await raiseEntityInsight(orgId, kind, id, actor, g.title, g.body, severity, withInitiative, derivedFrom)
    );
  }
  logReasoningDone(orgId, reasonScope, Date.now() - reasonStart, "ok");
  return created;
}

// Run a scoped analysis for one entity. Marks the live activity so the watchfloor
// reflects it, and never throws so it cannot break the triggering mutation.
export async function analyzeEntity(
  orgId: string,
  kind: EntityKind,
  id: string,
  actor: { authorId?: string | null } = {}
) {
  runBegin(`analyzing ${kind} posture`);
  try {
    const ctx = await gatherEntityState(orgId, kind, id);
    if (!ctx) return [];
    if (!process.env.ANTHROPIC_API_KEY) {
      runStage("recording finding");
      return await deterministicEntityInsights(orgId, kind, id, ctx.name, ctx.state, actor);
    }
    runStage("reasoning over posture");
    const created = await modelEntityInsights(orgId, kind, id, ctx.name, ctx.state, actor);
    runStage("recording finding");
    if (created.length === 0) {
      return await deterministicEntityInsights(orgId, kind, id, ctx.name, ctx.state, actor);
    }
    return created;
  } catch {
    return [];
  } finally {
    runEnd();
  }
}

// A client-scoped Argus sweep: the operator runs Argus over one client's own
// estate. It rescans each of the client's site domains with the real
// site-posture agent and runs a reasoning pass over the client, so the findings
// are real and scoped to that client. Marks the live activity for the watchfloor.
export async function runClientSweep(
  orgId: string,
  clientId: string,
  actor: {
    authorId?: string | null;
    authorName?: string | null;
    triggeredByType?: SweepTriggerType;
    triggeredByLabel?: string;
  } = {}
): Promise<{ sites: number; events: number; insights: number; skipped?: boolean }> {
  // Refuse to stack: if a sweep for this client is already in flight, do not run a
  // second one (scheduled runs and a manual click can otherwise overlap).
  const lockKey = `${orgId}:${clientId}`;
  if (inFlightClientSweeps.has(lockKey)) {
    return { sites: 0, events: 0, insights: 0, skipped: true };
  }
  inFlightClientSweeps.add(lockKey);
  runBegin("scanning client estate");
  resetSweepChecks();
  let events = 0;
  let insights = 0;
  let siteCount = 0;
  let clientName = "Client";
  // The capability ids that failed soft this sweep, plus a hard-failure reason, so the run finalizes with a
  // definitive terminal status in a finally that ALWAYS runs (never an ambiguously open run).
  const incomplete: string[] = [];
  let failureReason: string | null = null;
  try {
    const client = await prisma.client.findFirst({ where: { id: clientId, orgId }, select: { name: true } });
    clientName = client?.name ?? "Client";
    const sites = await prisma.site.findMany({
      where: { orgId, clientId },
      include: { domain: true },
    });
    siteCount = sites.length;
    runStage("scanning sites");
    for (const s of sites) {
      if (!s.domain) continue;
      // Re-verify ownership each sweep. A token-backed verification whose token has
      // gone missing drops out of verified here, and scanSitePosture then refuses
      // it. Grandfathered and not-yet-verified domains are untouched by the gate.
      await reVerifyDomain(orgId, s.domain.id).catch(() => {});
      const r = await scanSitePosture(orgId, s.id);
      events += r.events;
      insights += r.insights;
    }
    // Host linkage is evaluated by the entity analysis (which raises the
    // no-assigned-host finding when a site has none).
    setSweepCheck("host", "running");
    // ---- Layer 2 capabilities (client). The reasoning-over-posture (analyzeEntity) and the independent
    // outside-in probes all target THIS client's own domains, so they run through a BOUNDED pool capped at
    // capabilityConcurrency(): the independent probes overlap (collapsing the sequential wall-clock) while
    // the bound keeps probe concurrency against the client's own site polite (it never exceeds the cap) and
    // never trips the Anthropic rate limit. Every capability still runs and records its honest state; each is
    // fail-soft (one failing never breaks the sweep) and timed for the structured log. Each carries its
    // catalog id so a fail-soft this sweep surfaces as an honest INCOMPLETE state on that capability's card.
    const scopeLabel = `client:${clientName}`;
    // The fail-soft pool passes each capability its own AbortSignal (fired on the 180 s per-capability
    // timeout). clientCap now ACCEPTS and FORWARDS that signal so a capability can stop its in-flight work
    // (best-effort) instead of leaking it after the pool moves on. Capabilities that ignore the arg are
    // unaffected; the ones that make outbound network calls (brand-impersonation) thread it through.
    const clientCap = (id: string, label: string, run: (signal?: AbortSignal) => Promise<unknown>) => ({
      id,
      label,
      run: async (signal?: AbortSignal) => {
        const t0 = Date.now();
        try { await run(signal); } finally { logCapability(orgId, scopeLabel, label, Date.now() - t0); }
      },
    });
    const clientCaps = [
      clientCap("argus-core", "reasoning over posture", async () => {
        try { const ci = await analyzeEntity(orgId, "client", clientId, actor); insights += ci.length; } finally { setSweepCheck("host", "done"); }
      }),
      clientCap("cms-scan", "detecting outdated CMS components", () => runCmsScan(orgId, { clientId })),
      clientCap("supply-chain", "inventorying third-party scripts", () => runSupplyChain(orgId, { clientId })),
      clientCap("nuclei-scan", "running passive web templates", () => runNucleiScan(orgId, { clientId })),
      clientCap("edge-device-scan", "fingerprinting edge appliances", () => runEdgeDeviceScan(orgId, { clientId })),
      clientCap("deprecated-protocol-scan", "detecting deprecated protocols", () => runDeprecatedProtocolScan(orgId, { clientId })),
      clientCap("api-security-scan", "assessing API surface", () => runApiSecurityScan(orgId, { clientId })),
      clientCap("attack-surface-discovery", "discovering external attack surface", () => runAttackSurfaceDiscovery(orgId, { clientId })),
      clientCap("brand-impersonation-scan", "scanning for brand impersonation", (signal) => runBrandImpersonationScan(orgId, { clientId, signal })),
      // The repo default breach provider is a benign no-op (honest-unavailable until a subprocessor is wired).
      clientCap("breach-exposure", "checking breach and stealer-log exposure", () => runBreachExposure(orgId, { clientId })),
      clientCap("os-patch", "checking server end-of-life", () => runOsEol(orgId, { kind: "client", clientId, clientName })),
    ];
    const clientPool = await runFailSoftPool(clientCaps, capabilityConcurrency(), (label) => runStage(label), capabilityTimeoutMs());
    incomplete.push(...clientPool.failed);
    // Collapse contradictions and near-duplicates this sweep may have surfaced or
    // that were already open, before the client view reads the findings, so a
    // repeated sweep does not grow the open count.
    setSweepCheck("coherence", "running");
    runStage("coherence reconcile");
    await reconcileFindings(orgId);
    setSweepCheck("coherence", "done");
    return { sites: siteCount, events, insights };
  } catch (e) {
    failureReason = e instanceof Error ? e.message.slice(0, 300) : "client sweep failed";
    throw e;
  } finally {
    // Definitive terminal record + Layer 2 posture snapshot, written even on the fail-soft and the
    // hard-failure paths, so a client run is never left ambiguously open.
    await recordSweepRun(orgId, { kind: "client", clientId, clientName }, toSweepActor(actor), sweepTerminal(incomplete, failureReason));
    await recordLayer2Posture(orgId, { kind: "client", clientId, clientName });
    runEnd();
    inFlightClientSweeps.delete(lockKey);
  }
}

// Build the Argus watchfloor targets from real findings and watched clients. No
// fabrication: when there are no clients and no insights the scope stays quiet.
type WatchTargetColor = "red" | "amber" | "blue" | "green";
type WatchTarget = { bearing: number; r: number; c: WatchTargetColor; label: string; flag?: boolean };

const RANK: Record<WatchTargetColor, number> = { red: 0, amber: 1, blue: 2, green: 3 };

function shortLabel(s: string, max = 24) {
  const t = s.trim().toLowerCase();
  return t.length > max ? `${t.slice(0, max - 1)}...` : t;
}

export function buildArgusTargets(
  clients: { name: string; status: string }[],
  insights: { severity: Severity; title: string }[],
  agentNames: string[] = []
): { targets: WatchTarget[]; scanOrder: number[] } {
  if (clients.length === 0 && insights.length === 0 && agentNames.length === 0) {
    return { targets: [], scanOrder: [] };
  }

  const raw: { c: WatchTargetColor; label: string }[] = [];

  for (const i of insights) {
    raw.push({ c: severityColor(i.severity), label: shortLabel(i.title) });
  }

  // The real registered agents that watch the estate, passed in by the caller.
  for (const name of agentNames) {
    raw.push({ c: "blue", label: shortLabel(name, 16) });
  }

  for (const cl of clients) {
    if (cl.status === "active") raw.push({ c: "green", label: `${shortLabel(cl.name, 16)} · ok` });
  }

  raw.sort((x, y) => RANK[x.c] - RANK[y.c]);
  const capped = raw.slice(0, 9);

  const n = capped.length;
  const targets: WatchTarget[] = capped.map((t, i) => ({
    c: t.c,
    label: t.label,
    bearing: Math.round((i * (360 / n) + 18) % 360),
    r: 0.45 + ((i * 53) % 40) / 100,
    flag: t.c === "red" || t.c === "amber",
  }));

  const scanOrder = targets
    .map((t, i) => i)
    .sort((a, b) => RANK[targets[a].c] - RANK[targets[b].c] || a - b);

  return { targets, scanOrder };
}

// The Argus radar scoped to one client: its own sites (as watched nodes) and its
// own open findings (coloured by severity), nothing from the estate or another
// client. A clean client reads calm (only green site nodes, or empty); a client
// with high-severity findings reads agitated (red/amber flagged nodes). Used by
// the client dashboard and pinned by a test, so a forced cross-client id (a
// client with no sites and no findings) returns an empty, calm radar.
export async function buildClientRadar(
  orgId: string,
  clientId: string
): Promise<{ targets: WatchTarget[]; scanOrder: number[]; insights: number }> {
  const sites = await prisma.site.findMany({ where: { orgId, clientId }, select: { id: true, name: true } });
  const findings = await insightsForClient(orgId, clientId, sites.map((s) => s.id));
  const { targets, scanOrder } = buildArgusTargets(
    sites.map((s) => ({ name: s.name, status: "active" })),
    findings.map((f) => ({ severity: f.severity, title: f.title })),
    []
  );
  return { targets, scanOrder, insights: findings.length };
}
