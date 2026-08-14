import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { capabilityOfSource } from "@/lib/cyber";
import { validateFinding, type SafeProber } from "@/lib/agents/safe-validation";
import { isProvenStatus } from "@/lib/agents/continuous-validation";
import { scanSitePosture } from "@/lib/agents/site-posture";
import { runNucleiForSite } from "@/lib/agents/nuclei-scan";

/*
 * Remediation retest on demand. The verification loop already auto-closes a finding when the NEXT
 * clean sweep no longer reproduces it (reconcileCapabilityFindings / verifyRescanResolved store the
 * passing re-scan as proof). This adds an operator-triggered IMMEDIATE retest of one finding: re-run
 * the SAME real check for that finding now, rather than waiting for the next sweep.
 *
 * THE LINE (load-bearing honesty):
 *   - NO FABRICATED CLOSE: a finding closes ONLY on a genuine clean result from a re-scan that
 *     actually ran, with the verifying scan stored as evidence (the existing loop's honesty). The
 *     retest never sets a finding resolved itself; it re-runs the real check and reads the result. A
 *     still-present finding reports still-present.
 *   - LAYER 3 IS GATED: for a proven (Layer 3) finding the retest RE-VALIDATES through the gate and the
 *     autonomic safety governor (validateFinding -> canRunActiveTest), denied without an active
 *     authorization, never a passive close. A Layer 3 finding is never closed by a retest; its proof is
 *     re-confirmed (still live) or honestly not re-confirmed.
 *   - SCORE DISCIPLINE: the retest moves no score itself; the only posture change is whatever the real
 *     re-scan legitimately produces (a verified close, a refreshed severity), exactly as a sweep would.
 */

export type RetestOutcome = "closed" | "still-present" | "scan-unavailable" | "re-validated" | "unconfirmed";

export type RetestResult =
  | { ran: false; status: "not-found" | "not-open" | "unsupported" | "denied"; reason: string }
  | { ran: true; layer: "passive" | "validated"; outcome: RetestOutcome; verifyingScanEventId?: string | null; reason: string };

type RetestFinding = { id: string; sourceAgent: string; entityType: string; entityId: string; title: string; severity: string; status: string; validationStatus: string | null };

// The re-scan step: re-run the SAME real check for one finding's entity NOW. It performs the real
// capability scan (which records its own verifying Event and runs the verify loop, closing the finding
// only on a genuine clean result), and returns whether a scan actually ran. Returns null when no
// on-demand re-scan is wired for that capability (then the retest is honestly unavailable, never a
// fabricated close). Injectable so a test drives the real verify loop with deterministic inputs.
export type RetestRunner = (input: { orgId: string; finding: RetestFinding; now: Date }) => Promise<{ scanRan: boolean } | null>;

// The default dispatch: re-run the originating capability for a single in-scope entity. Only the
// capabilities with a genuine single-entity re-run are wired (the outside-in site checks); everything
// else returns null (honestly unavailable) rather than a fabricated or whole-sweep re-run.
async function defaultRetestRunner({ orgId, finding }: { orgId: string; finding: RetestFinding; now: Date }): Promise<{ scanRan: boolean } | null> {
  const cap = capabilityOfSource(finding.sourceAgent);
  if (finding.entityType !== "site") return null;
  if (cap === "site-posture") {
    const r = await scanSitePosture(orgId, finding.entityId);
    return { scanRan: !r.skipped };
  }
  if (cap === "nuclei-scan") {
    const site = await prisma.site.findFirst({ where: { id: finding.entityId, orgId }, include: { domain: true } });
    const host = site?.domain?.name ?? "";
    if (!host) return { scanRan: false };
    const r = await runNucleiForSite(orgId, { id: finding.entityId, host });
    return { scanRan: r.status !== "unavailable" };
  }
  return null;
}

async function stampRetest(findingId: string, now: Date, outcome: RetestOutcome): Promise<void> {
  await prisma.insight.update({ where: { id: findingId }, data: { lastRetestAt: now, lastRetestOutcome: outcome } });
}

// Retest ONE finding on demand. For a Layer 3 proven finding it re-validates through the gate and the
// governor (denied without authorization, never a passive close). For a Layer 1/2 finding it re-runs
// the real check for the finding's entity and lets the existing verify loop close it ONLY on a genuine
// clean re-scan (with the verifying scan as evidence), else reports still-present. The runner is
// injectable; the prober is passed through to the gated Layer 3 re-validation.
export async function retestFinding(
  orgId: string,
  findingId: string,
  opts: { now?: Date; environment?: string; prober?: SafeProber; runner?: RetestRunner; actorId?: string | null } = {}
): Promise<RetestResult> {
  const now = opts.now ?? new Date();
  const finding = await prisma.insight.findFirst({
    where: { id: findingId, orgId },
    select: { id: true, sourceAgent: true, entityType: true, entityId: true, title: true, severity: true, status: true, validationStatus: true },
  });
  if (!finding) return { ran: false, status: "not-found", reason: "finding not found" };
  if (finding.status !== "open" && finding.status !== "acknowledged") {
    return { ran: false, status: "not-open", reason: `the finding is ${finding.status}; an on-demand retest re-runs the check for an open finding only` };
  }

  // Layer 3 proven: re-validate through the gate and the governor. Never a passive close.
  if (isProvenStatus(finding.validationStatus)) {
    const environment = opts.environment ?? "staging";
    const v = await validateFinding(orgId, findingId, { environment, prober: opts.prober, actorId: opts.actorId, now });
    if (!v.ran) {
      await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "retest.denied", entityType: "insight", entityId: findingId, after: { layer: "validated", reason: v.reason } });
      return { ran: false, status: "denied", reason: `the Layer 3 retest is gated: ${v.reason}. Nothing ran (a proven finding is never closed by a passive retest).` };
    }
    const outcome: RetestOutcome = v.confirmed ? "re-validated" : "unconfirmed";
    await stampRetest(findingId, now, outcome);
    await recordAudit({ orgId, actorType: "automation", actorId: opts.actorId ?? null, action: "retest.revalidated", entityType: "insight", entityId: findingId, after: { layer: "validated", outcome, authorizationId: v.authorizationId } });
    return v.confirmed
      ? { ran: true, layer: "validated", outcome: "re-validated", reason: `re-validated through the governor; the exposure is still live (${v.observation})` }
      : { ran: true, layer: "validated", outcome: "unconfirmed", reason: `the gated re-validation could not re-confirm the exposure now (${v.observation}); the proof is not re-confirmed and the finding is NOT closed (a Layer 3 finding never closes on a passive retest)` };
  }

  // Layer 1/2: re-run the SAME real check for the entity; the verify loop closes it only on a genuine
  // clean re-scan with the verifying scan stored as evidence.
  const scan = await (opts.runner ?? defaultRetestRunner)({ orgId, finding, now });
  if (scan == null) {
    return { ran: false, status: "unsupported", reason: `no on-demand re-scan is wired for the "${capabilityOfSource(finding.sourceAgent)}" capability; the retest is unavailable (never a fabricated close). Run a full sweep to re-check it.` };
  }

  const after = await prisma.insight.findUnique({ where: { id: findingId }, select: { status: true, resolutionEvidence: true } });

  if (!scan.scanRan) {
    await stampRetest(findingId, now, "scan-unavailable");
    await recordAudit({ orgId, actorType: "automation", actorId: opts.actorId ?? null, action: "retest.ran", entityType: "insight", entityId: findingId, after: { layer: "passive", outcome: "scan-unavailable" } });
    return { ran: true, layer: "passive", outcome: "scan-unavailable", reason: "the re-scan could not complete (target unavailable); the finding stays open (no fabricated close)" };
  }

  if (after?.status === "resolved") {
    const ev = (after.resolutionEvidence as { verifyingScanEventId?: string } | null)?.verifyingScanEventId ?? null;
    await stampRetest(findingId, now, "closed");
    await recordAudit({ orgId, actorType: "automation", actorId: opts.actorId ?? null, action: "retest.ran", entityType: "insight", entityId: findingId, after: { layer: "passive", outcome: "closed", verifyingScanEventId: ev } });
    return { ran: true, layer: "passive", outcome: "closed", verifyingScanEventId: ev, reason: `the re-scan no longer reproduces this finding; it was closed with the verifying scan ${ev ?? "(event)"} stored as evidence` };
  }

  await stampRetest(findingId, now, "still-present");
  await recordAudit({ orgId, actorType: "automation", actorId: opts.actorId ?? null, action: "retest.ran", entityType: "insight", entityId: findingId, after: { layer: "passive", outcome: "still-present" } });
  return { ran: true, layer: "passive", outcome: "still-present", reason: "the re-scan still reproduces this finding; it stays open (still present)" };
}
