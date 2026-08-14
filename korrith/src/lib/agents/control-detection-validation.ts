import type { Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { recordEvent } from "@/lib/events";
import type { ActiveScope } from "@/lib/profile";
import {
  runEmulationPlan,
  EMULATION_FINDING_SOURCE,
  type EmulationPlan,
  type EmulationRunResult,
  type RunEmulationInput,
} from "@/lib/agents/adversary-emulation";

/*
 * Control-and-detection validation (purple team). The blue-team half of the gated adversary-emulation
 * cage: per emulated technique, after the cage has produced a benign proof, CHECK A REAL DETECTION-
 * TELEMETRY SOURCE for whether the technique raised an alert, and record an honest detection OUTCOME.
 *
 * THE LINE (load-bearing):
 *   - "detected"      a real telemetry source was checked and CONFIRMED an alert/signal in the window.
 *   - "not-detected"  a real telemetry source WAS checked and showed nothing.
 *   - "unavailable"   NO telemetry source is wired, so detection could not be checked.
 *   NEVER "not-detected" without actually checking a source: a not-detected is a CHECKED gap, never a
 *   fabricated one. When no source is wired the outcome is "unavailable", never "not-detected".
 *
 * Composition, not new offense: the active half is the EXISTING gated, staging-only, kill-switched,
 * benign-proof-only emulation cage (runEmulationPlan). This module adds the DETECTION read on top. The
 * telemetry source is INJECTABLE (configured:false default = honest-unavailable), exactly like the
 * breach-intel provider; the operator wires their own SIEM/EDR, and the repo ships a benign default
 * backed by the platform's own runtime-intrusion telemetry (CrowdSec). The detection read is passive
 * (it reads logs), so the capability stays inside the Layer 3 gate via the emulation it composes.
 *
 * Operator-only: detection outcomes attach to the emulation's platform-scoped findings, so a client
 * report never carries them. Moves no score: it records events/audit and annotates evidence only; it
 * creates no scored finding and changes no severity.
 */

export const DETECTION_VALIDATION_SOURCE = "control-detection-validation";
// How far back from the check time a wired telemetry source is consulted for an alert on the emulated
// technique. Generous, so a delayed alert is still caught; the injected provider may ignore it.
export const DETECTION_LOOKBACK_MS = 60 * 60 * 1000; // 1 hour

// The three honest outcomes. "not-checked" is the state BEFORE a detection validation has run for an
// emulated technique (it appears in the coverage map, never as a claimed gap).
export type DetectionOutcome = "detected" | "not-detected" | "unavailable";

// ---- the injectable telemetry provider (honest-unavailable default) -----------------------------

export type DetectionTelemetryQuery = { techniqueId: string; tactic: string; target: string; since: Date; until: Date };
// A real detection signal from the telemetry source. No offensive content: the source, a short signal
// label, when it fired, and an optional defensive detail.
export type DetectionHit = { source: string; signal: string; at: string; detail?: string };
export type DetectionTelemetryProvider = {
  id: string;
  // false => no telemetry source is wired: every check is honest-unavailable, NEVER not-detected.
  configured: boolean;
  query: (q: DetectionTelemetryQuery) => Promise<DetectionHit[]>;
};

// The repo default: no telemetry source is wired, so detection is honest-unavailable. The operator
// injects their own SIEM/EDR provider, or the platform-backed provider below, behind this interface.
export const noopDetectionProvider: DetectionTelemetryProvider = {
  id: "none",
  configured: false,
  query: async () => { throw new Error("no detection-telemetry source is configured"); },
};

// A benign, repo-backed telemetry provider over the platform's OWN runtime-intrusion telemetry
// (CrowdSec). It is "configured" (a source exists to check) only when a recent CrowdSec read was
// actually reachable; otherwise it is honest-unavailable. The query reads the CrowdSec decisions
// recorded in the window as the detection signal. CrowdSec is estate (platform) scoped, which matches
// the operator-only nature of detection validation. A richer, technique-tagged SIEM/EDR provider is a
// drop-in replacement behind the same interface.
export async function platformDetectionProvider(orgId: string): Promise<DetectionTelemetryProvider> {
  const recent = await prisma.event.findFirst({
    where: { orgId, source: "crowdsec", type: "crowdsec.scanned" },
    orderBy: { createdAt: "desc" },
    select: { payload: true },
  });
  const p = (recent?.payload ?? null) as Record<string, unknown> | null;
  const reachable = !!(p && p.reachable === true);
  return {
    id: reachable ? "crowdsec" : "none",
    configured: reachable,
    query: async (q) => {
      if (!reachable) return [];
      const evs = await prisma.event.findMany({
        where: { orgId, source: "crowdsec", type: "crowdsec.scanned", createdAt: { gte: q.since, lte: q.until } },
        orderBy: { createdAt: "desc" },
        select: { createdAt: true, payload: true },
      });
      const hits: DetectionHit[] = [];
      for (const e of evs) {
        const ep = (e.payload ?? {}) as Record<string, unknown>;
        const localDetections = Number((ep.breakdown as Record<string, unknown> | null)?.localDetections ?? 0);
        const blocked = Number(ep.blocked24h ?? 0);
        // A real local detection or a block in the window is a runtime-intrusion signal. Community
        // blocklist pre-blocks (intel only) are deliberately NOT treated as a detection of the emulation.
        if (ep.status === "found" && (localDetections > 0 || blocked > 0)) {
          const scenarios = Array.isArray(ep.scenarios) ? (ep.scenarios as unknown[]).map(String) : [];
          hits.push({ source: "crowdsec", signal: scenarios[0] ?? "runtime intrusion decision", at: e.createdAt.toISOString(), detail: `${localDetections} local detection(s), ${blocked} blocked in 24h` });
        }
      }
      return hits;
    },
  };
}

// ---- the detection validation (per emulated technique) ------------------------------------------

export type DetectionResult = {
  techniqueId: string;
  name: string;
  tactic: string;
  target: string;
  outcome: DetectionOutcome;
  telemetrySource: string;
  hitCount: number;
  detectionGap: string;
  emulationFindingId: string | null;
};

// Validate detection for a COMPLETED emulation run: for each step the cage actually emulated (benign
// proof), check the telemetry source and record the honest outcome. Only steps that passed the gate and
// produced a benign proof are checked (never a fabricated technique). Operator-only; moves no score.
export async function validateDetectionForRun(
  orgId: string,
  plan: EmulationPlan,
  run: EmulationRunResult,
  opts: { telemetry?: DetectionTelemetryProvider; now?: Date },
): Promise<{ results: DetectionResult[]; checked: number; detected: number; gaps: number; unavailable: number }> {
  const now = opts.now ?? new Date();
  const since = new Date(now.getTime() - DETECTION_LOOKBACK_MS);
  const provider = opts.telemetry ?? (await platformDetectionProvider(orgId));
  const results: DetectionResult[] = [];

  for (const sr of run.steps) {
    if (sr.status !== "emulated_benign_proof") continue; // only actually-emulated techniques are checked
    const step = plan.steps[sr.index];
    if (!step) continue;
    const tech = step.technique;

    // The outcome rule. With NO source wired the outcome is "unavailable" (never not-detected); with a
    // source, it is detected when the source returned a real signal and not-detected when it showed
    // nothing. The source is always actually consulted before a gap is ever recorded.
    let outcome: DetectionOutcome;
    let hits: DetectionHit[] = [];
    if (!provider.configured) {
      outcome = "unavailable";
    } else {
      hits = await provider.query({ techniqueId: tech.techniqueId, tactic: tech.tactic, target: sr.target, since, until: now });
      outcome = hits.length > 0 ? "detected" : "not-detected";
    }

    // Annotate the emulation's platform finding with the detection outcome (operator-only; no severity
    // or score change). The coverage map reads the outcome from here.
    if (sr.findingId_out) {
      const f = await prisma.insight.findFirst({ where: { id: sr.findingId_out, orgId }, select: { validationEvidence: true } });
      if (f) {
        const ev = { ...((f.validationEvidence ?? {}) as Record<string, unknown>), detection: { outcome, telemetrySource: provider.id, hitCount: hits.length, checkedAt: now.toISOString(), window: { since: since.toISOString(), until: now.toISOString() }, note: outcome === "unavailable" ? "no detection-telemetry source is wired, so detection could not be checked (not a clean bill, not a gap)" : outcome === "detected" ? "a real telemetry source confirmed an alert for the emulated technique" : "a real telemetry source was checked and showed no alert for the emulated technique (a checked detection gap)" } } as Prisma.InputJsonObject;
        await prisma.insight.update({ where: { id: sr.findingId_out }, data: { validationEvidence: ev } });
      }
    }

    // The audit trail: a detection.validated event + audit, operator-scoped (platform). No secret, no
    // offensive detail: the technique reference, target, outcome and source only.
    await recordEvent({ orgId, source: DETECTION_VALIDATION_SOURCE, type: "detection.validated", severity: "info", entityType: "platform", entityId: "estate", payload: { techniqueId: tech.techniqueId, tactic: tech.tactic, target: sr.target, outcome, telemetrySource: provider.id, hitCount: hits.length, emulationFindingId: sr.findingId_out, checkedAt: now.toISOString() } });
    await recordAudit({ orgId, actorType: "automation", action: "control-detection.validated", entityType: "active-test-detection", entityId: sr.findingId_out ?? step.findingId, after: { techniqueId: tech.techniqueId, target: sr.target, outcome, telemetrySource: provider.id, hitCount: hits.length } });

    results.push({ techniqueId: tech.techniqueId, name: tech.name, tactic: tech.tactic, target: sr.target, outcome, telemetrySource: provider.id, hitCount: hits.length, detectionGap: tech.detectionGap, emulationFindingId: sr.findingId_out });
  }

  const detected = results.filter((r) => r.outcome === "detected").length;
  const gaps = results.filter((r) => r.outcome === "not-detected").length;
  const unavailable = results.filter((r) => r.outcome === "unavailable").length;
  return { results, checked: results.length, detected, gaps, unavailable };
}

// Run a control-and-detection (purple team) validation end to end: emulate the plan through the EXISTING
// gated cage, then validate detection per emulated technique. The active half is fully gated (the cage
// gates, kill-switches and contains every step); the detection half is a passive telemetry read.
export async function runControlDetectionValidation(
  orgId: string,
  plan: EmulationPlan,
  input: RunEmulationInput & { telemetry?: DetectionTelemetryProvider },
): Promise<{ run: EmulationRunResult; detection: Awaited<ReturnType<typeof validateDetectionForRun>> }> {
  const now = input.now ?? new Date();
  const run = await runEmulationPlan(orgId, plan, input);
  const detection = await validateDetectionForRun(orgId, plan, run, { telemetry: input.telemetry, now });
  return { run, detection };
}

// ---- the detection-coverage map (operator-only) -------------------------------------------------

export type DetectionCoverageRow = {
  techniqueId: string;
  name: string;
  tactic: string;
  target: string;
  outcome: DetectionOutcome | "not-checked";
  telemetrySource: string | null;
  detectionGap: string;
  checkedAt: string | null;
};

// The detection-coverage map for DEFENSIVE reporting: per emulated technique, the honest detection
// outcome and the gap to close. Estate-only (operator): a client scope returns an empty map (these are
// platform-scoped detection-gap findings, never client-facing). Honest-empty when nothing was emulated.
// The "gaps" are the checked not-detected techniques; "unavailable" techniques are surfaced distinctly
// (a missing telemetry source is a different problem from a real detection gap, and never a fabricated
// gap). Reads from the emulation findings; runs nothing.
export async function detectionCoverageForScope(orgId: string, scope: ActiveScope): Promise<{
  rows: DetectionCoverageRow[];
  detected: number;
  gaps: number;
  unavailable: number;
  notChecked: number;
  empty: boolean;
}> {
  if (scope.kind === "client") return { rows: [], detected: 0, gaps: 0, unavailable: 0, notChecked: 0, empty: true };
  const findings = await prisma.insight.findMany({
    where: { orgId, sourceAgent: EMULATION_FINDING_SOURCE, status: { in: ["open", "acknowledged"] } },
    orderBy: { createdAt: "desc" },
    take: 100,
    select: { validationEvidence: true },
  });
  const rows: DetectionCoverageRow[] = [];
  for (const f of findings) {
    const ev = (f.validationEvidence ?? {}) as Record<string, unknown>;
    if (!ev.techniqueId) continue;
    const det = (ev.detection ?? null) as Record<string, unknown> | null;
    const outcome = (det?.outcome as DetectionOutcome | undefined) ?? "not-checked";
    rows.push({
      techniqueId: String(ev.techniqueId),
      name: String(ev.techniqueName ?? ""),
      tactic: String(ev.tactic ?? ""),
      target: String(ev.target ?? ""),
      outcome,
      telemetrySource: det ? String(det.telemetrySource ?? "none") : null,
      detectionGap: String(ev.detectionGap ?? ""),
      checkedAt: det?.checkedAt ? String(det.checkedAt) : null,
    });
  }
  const detected = rows.filter((r) => r.outcome === "detected").length;
  const gaps = rows.filter((r) => r.outcome === "not-detected").length;
  const unavailable = rows.filter((r) => r.outcome === "unavailable").length;
  const notChecked = rows.filter((r) => r.outcome === "not-checked").length;
  return { rows, detected, gaps, unavailable, notChecked, empty: rows.length === 0 };
}

// A cheap coverage state for the operator control surface: how many techniques have been emulated and,
// of those, the detection breakdown. Operator-only (a client returns an empty/idle state).
export async function controlDetectionCoverage(orgId: string, scope: ActiveScope): Promise<{
  state: "live" | "available" | "operator-only";
  emulated: number;
  detected: number;
  gaps: number;
  unavailable: number;
}> {
  if (scope.kind === "client") return { state: "operator-only", emulated: 0, detected: 0, gaps: 0, unavailable: 0 };
  const cov = await detectionCoverageForScope(orgId, scope);
  return { state: cov.empty ? "available" : "live", emulated: cov.rows.length, detected: cov.detected, gaps: cov.gaps, unavailable: cov.unavailable };
}
