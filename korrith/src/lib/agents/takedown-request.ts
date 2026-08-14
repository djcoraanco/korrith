import type { ActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { recordAudit } from "@/lib/audit";
import { impersonationKillChainForScope } from "@/lib/agents/brand-impersonation-scan";

/*
 * D6 -- TAKEDOWN / REMOVAL-REQUEST WORKFLOW. It COMPOSES the existing 3.1 impersonation kill-chain (the
 * takedown targets -- confirmed, armed lookalikes) into a PREPARE-AND-TRACK removal-request workflow with a
 * HUMAN-AUTHORIZED send. It builds the request package from the dossier and tracks its honest lifecycle; it
 * re-implements no detection. Read composition + append-only lifecycle events (zero migration). No score.
 *
 * THE RISK CLASS (D6 is the first outbound-action feature): a takedown request is an action in a CLIENT'S
 * NAME to a third party (host / registrar / abuse desk / platform). So the discipline is:
 *   - PREPARE-AND-TRACK, HUMAN-AUTHORIZED SEND -- NOT silent auto-submission. Korrith prepares the request and
 *     tracks its lifecycle; the SEND requires an explicit HUMAN AUTHORIZATION (authorizeTakedownSend). Korrith
 *     does NOT auto-transmit in a client's name. STAGE 1 MAKES NO OUTBOUND NETWORK CALL AT ALL -- this is the
 *     prepare / track / authorize layer; a human submits the prepared request externally, or a later,
 *     separately-gated capability transmits. Either way the send is human-authorized and recorded.
 *   - THE SEND IS GATED + AUDITED (same discipline as an active-testing arm): authorizeTakedownSend records
 *     WHO authorized this specific takedown, for WHAT target, WHEN, on the tamper-evident audit trail
 *     (recordAudit), and recordTakedownSubmission is FAIL-CLOSED -- it refuses to mark a request "submitted"
 *     unless a human authorization was recorded first.
 *   - HONEST LIFECYCLE, NO FABRICATED TAKEDOWN (type-level): the TakedownLifecycleState union types "actioned"
 *     (content actually removed) with a MANDATORY confirmedGoneAt + confirmationRef (a reference to a real
 *     re-scan proving the target is gone). A submitted request reads "submitted", NEVER "removed". The fold
 *     produces "actioned" ONLY from an event carrying a real confirmation, and recordTakedownOutcome REFUSES an
 *     "actioned" with no confirmation reference. Korrith never shows a client their leak is gone unless it is
 *     confirmed gone.
 */

export const TAKEDOWN_AGENT = "takedown-request";

// The takedown target kinds. Only impersonation lookalikes are grounded today (the 3.1 kill-chain). Hosted
// leaks light up when a public-leak producer is wired (honest-unavailable until then -- never a fabricated
// takedown target).
export type TakedownTargetKind = "impersonation-domain" | "hosted-leak";

// The honest lifecycle states. "prepared" (built, not yet authorized) -> "authorized" (a human authorized the
// send) -> "submitted" (recorded submitted, only after authorization) -> "acknowledged" -> terminal
// "actioned" | "rejected" | "no-response".
export const TAKEDOWN_STATES = ["prepared", "authorized", "submitted", "acknowledged", "actioned", "rejected", "no-response"] as const;
export type TakedownState = (typeof TAKEDOWN_STATES)[number];

// The lifecycle state. The union makes a FABRICATED TAKEDOWN UNREPRESENTABLE:
//   - "actioned" REQUIRES confirmedGoneAt + confirmationRef (a reference to a real re-scan proving removal);
//   - "submitted" REQUIRES authorizedBy (a send is only reachable after a human authorization);
//   - no other state can express "removed".
export type TakedownLifecycleState =
  | { state: "prepared" }
  | { state: "authorized"; authorizedBy: string; authorizedAt: string }
  | { state: "submitted"; authorizedBy: string; submittedBy: string; submittedAt: string }
  | { state: "acknowledged"; acknowledgedAt: string }
  | { state: "actioned"; confirmedGoneAt: string; confirmationRef: string }
  | { state: "rejected"; reason: string; rejectedAt: string }
  | { state: "no-response"; since: string };

// The prepared removal-request package: what a human needs to submit the request (evidence + a templated
// request). Korrith prepares it; it does not transmit it.
export type TakedownPackage = { evidence: string[]; abuseContact: string | null; requestText: string };

export type TakedownRequest = {
  targetKind: TakedownTargetKind;
  targetRef: string; // the lookalike domain (or, later, a hosted-leak location/fingerprint)
  targetLabel: string;
  preparedAt: string;
  lifecycle: TakedownLifecycleState;
  package: TakedownPackage;
};

export type TakedownWorkflow = {
  scope: "estate" | "client";
  scopeLabel: string;
  requests: TakedownRequest[]; // CLIENT detail; [] on estate (counts-only, no per-client target crosses)
  candidateCount: number; // armed takedown candidates (client: requests.length; estate: rollup armed sum)
  hostedLeaksAvailable: boolean; // false today -- no public-leak producer wired (honest-unavailable target kind)
  note: string;
};

// The scannable channel copy of the takedown workflow, for the anti-overpromise framing guard. A takedown
// surface must never overpromise a removal ("guaranteed removal" -- already caught by the guarantee ban) and,
// load-bearingly, must never render a submitted request as removed (enforced by the lifecycle TYPE + render,
// not by vocabulary). This joins the workflow note + each request's label and prepared request text.
export function takedownFramingText(wf: TakedownWorkflow): string {
  const parts: string[] = [wf.note];
  for (const r of wf.requests) parts.push(r.targetLabel, r.package.requestText);
  return parts.join("\n");
}

// ---- the fold: derive the lifecycle from the append-only takedown events (the confirmation guard) ----------
// Reads the events for one target in order and folds to the current state. "actioned" is produced ONLY from an
// event that carries a real confirmationRef; a malformed "actioned" event (no confirmation) is IGNORED, so a
// fabricated removal is unreachable. "submitted" is produced ONLY when an authorizedBy is present.
export function foldTakedownLifecycle(events: { type: string; payload: unknown }[]): TakedownLifecycleState {
  let lc: TakedownLifecycleState = { state: "prepared" };
  const p = (e: { payload: unknown }) => (e.payload && typeof e.payload === "object" ? (e.payload as Record<string, unknown>) : {});
  const str = (v: unknown): string | null => (typeof v === "string" && v.trim().length > 0 ? v : null);
  for (const e of events) {
    const d = p(e);
    switch (e.type) {
      case "takedown.authorized": {
        const by = str(d.authorizedBy);
        if (by) lc = { state: "authorized", authorizedBy: by, authorizedAt: str(d.at) ?? "" };
        break;
      }
      case "takedown.submitted": {
        // A send is only reachable after a human authorization -- require the authorizedBy carried forward.
        const by = str(d.authorizedBy);
        const sub = str(d.submittedBy);
        if (by && sub) lc = { state: "submitted", authorizedBy: by, submittedBy: sub, submittedAt: str(d.at) ?? "" };
        break;
      }
      case "takedown.acknowledged":
        lc = { state: "acknowledged", acknowledgedAt: str(d.at) ?? "" };
        break;
      case "takedown.actioned": {
        // NO FABRICATED TAKEDOWN: "actioned" requires a real confirmation reference. Without it, the event is
        // ignored -- the request stays at its prior state, never fabricated "removed".
        const ref = str(d.confirmationRef);
        if (ref) lc = { state: "actioned", confirmedGoneAt: str(d.at) ?? "", confirmationRef: ref };
        break;
      }
      case "takedown.rejected":
        lc = { state: "rejected", reason: str(d.reason) ?? "rejected", rejectedAt: str(d.at) ?? "" };
        break;
      case "takedown.no-response":
        lc = { state: "no-response", since: str(d.at) ?? "" };
        break;
    }
  }
  return lc;
}

// Build the prepared removal-request package from an impersonation kill-chain target. Evidence is the observed
// lookalike signals + stage; the request text is a templated abuse report for a HUMAN to submit. No transmission.
function buildTakedownPackage(d: { candidate: string; brandDomain: string; technique: string; signals: string[]; stage: string }): TakedownPackage {
  const evidence = [
    `Lookalike domain: ${d.candidate}`,
    `Impersonates: ${d.brandDomain} (${d.technique})`,
    `Observed signals: ${d.signals.join(", ") || "registered"}`,
    `Kill-chain stage: ${d.stage}`,
    "Observed outside-in (public DNS / Certificate Transparency / RDAP); Korrith never connected to the site.",
  ];
  const requestText = `Requesting removal of ${d.candidate}, a ${d.technique} lookalike impersonating ${d.brandDomain}. It has been observed at kill-chain stage "${d.stage}" with signals: ${d.signals.join(", ") || "registered"}. This impersonation puts the brand's customers at risk of credential theft. Please investigate and remove the offending domain/content per your abuse policy. Evidence attached.`;
  return { evidence, abuseContact: null, requestText };
}

// The takedown-request workflow for a scope. CLIENT: one prepared request per armed (confirmed weaponized/live)
// lookalike, each with its folded lifecycle. ESTATE: counts-only (no per-client target crosses the boundary).
// Read-only composition + fold of the append-only lifecycle events. No transmission, no score.
export async function takedownRequestsForScope(orgId: string, scope: ActiveScope): Promise<TakedownWorkflow> {
  const kc = await impersonationKillChainForScope(orgId, scope);
  const isEstate = scope.kind === "estate";
  const scopeLabel = isEstate ? "estate" : scope.clientName;

  if (isEstate) {
    const candidateCount = kc.rollup.reduce((s, r) => s + r.armedCount, 0);
    return {
      scope: "estate",
      scopeLabel,
      requests: [],
      candidateCount,
      hostedLeaksAvailable: false,
      note: `${candidateCount} armed lookalike takedown candidate(s) across the portfolio (counts only; a client's targets and request detail never cross the estate boundary). Hosted-leak takedowns light up when a public-leak producer is wired.`,
    };
  }

  // CLIENT: the armed (confirmed weaponized/live) lookalikes are the real takedown candidates today.
  const armed = kc.domains.filter((d) => d.armed);
  const requests: TakedownRequest[] = [];
  for (const d of armed) {
    const events = await prisma.event.findMany({ where: { orgId, source: TAKEDOWN_AGENT, entityId: d.candidate }, orderBy: { createdAt: "asc" }, select: { type: true, payload: true } });
    requests.push({
      targetKind: "impersonation-domain",
      targetRef: d.candidate,
      targetLabel: `${d.candidate} (lookalike of ${d.brandDomain})`,
      preparedAt: d.firstSeenAt,
      lifecycle: foldTakedownLifecycle(events),
      package: buildTakedownPackage(d),
    });
  }
  return {
    scope: "client",
    scopeLabel,
    requests,
    candidateCount: requests.length,
    hostedLeaksAvailable: false,
    note: "Prepared removal requests for confirmed, armed lookalikes. Korrith PREPARES and TRACKS; a send is human-authorized and Korrith does not transmit in your name. A request reads submitted until removal is CONFIRMED by a re-scan -- never a fabricated 'removed'. Hosted-leak takedowns light up when a public-leak producer is wired.",
  };
}

// ---- the send-authorization gate (recorded + audited; NO transmission) -------------------------------------

// Authorize a takedown SEND for a specific target: an explicit HUMAN authorization, recorded on the append-only
// lifecycle AND on the tamper-evident audit trail (who authorized, what target, when). It transmits NOTHING --
// it records that a human authorized the send. A submission cannot be recorded without this first (fail-closed).
export async function authorizeTakedownSend(orgId: string, targetRef: string, input: { authorizedBy: string; actorId?: string | null }): Promise<{ ok: boolean; reason: string }> {
  const by = input.authorizedBy.trim();
  if (!by) return { ok: false, reason: "an authorizer (name / title) is required to authorize a takedown send" };
  const target = targetRef.trim();
  if (!target) return { ok: false, reason: "a takedown target is required" };
  const at = new Date().toISOString();
  await recordEvent({ orgId, source: TAKEDOWN_AGENT, type: "takedown.authorized", severity: "info", entityType: "takedown-target", entityId: target, payload: { targetRef: target, authorizedBy: by, at } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "takedown.send.authorized", entityType: "takedown-target", entityId: target, after: { authorizedBy: by, targetRef: target, at } });
  return { ok: true, reason: `Takedown send AUTHORIZED for ${target} by ${by} (recorded on the audit trail). Korrith does not transmit -- submit the prepared request, then record the submission.` };
}

// Record that the (human-authorized) takedown request was SUBMITTED to the third party. FAIL-CLOSED: it refuses
// unless a human authorization was recorded first (a send in a client's name is never recorded without one).
// Records the transition + audits it. NO transmission -- a human submitted the prepared request externally.
export async function recordTakedownSubmission(orgId: string, targetRef: string, input: { submittedBy: string; actorId?: string | null }): Promise<{ ok: boolean; reason: string }> {
  const sub = input.submittedBy.trim();
  if (!sub) return { ok: false, reason: "the submitter (name / title) is required" };
  const target = targetRef.trim();
  const events = await prisma.event.findMany({ where: { orgId, source: TAKEDOWN_AGENT, entityId: target }, orderBy: { createdAt: "asc" }, select: { type: true, payload: true } });
  const lc = foldTakedownLifecycle(events);
  if (lc.state !== "authorized" && lc.state !== "submitted") {
    return { ok: false, reason: "a takedown send must be HUMAN-AUTHORIZED before it can be recorded as submitted (authorize the send first) -- fail-closed, Korrith never records an outbound action in a client's name without a recorded authorization" };
  }
  const authorizedBy = lc.state === "authorized" ? lc.authorizedBy : lc.authorizedBy;
  const at = new Date().toISOString();
  await recordEvent({ orgId, source: TAKEDOWN_AGENT, type: "takedown.submitted", severity: "info", entityType: "takedown-target", entityId: target, payload: { targetRef: target, authorizedBy, submittedBy: sub, at } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "takedown.submitted", entityType: "takedown-target", entityId: target, after: { authorizedBy, submittedBy: sub, targetRef: target, at } });
  return { ok: true, reason: `Recorded submitted for ${target} (authorized by ${authorizedBy}). It reads "submitted" -- never "removed" -- until a re-scan CONFIRMS the target is gone.` };
}

export type TakedownOutcome = "acknowledged" | "actioned" | "rejected" | "no-response";

// Record a takedown outcome. NO FABRICATED TAKEDOWN (the runtime guard, matching the type-level one): "actioned"
// (content removed) is REFUSED without a real confirmation reference (a re-scan proving the target is gone).
export async function recordTakedownOutcome(orgId: string, targetRef: string, input: { outcome: TakedownOutcome; confirmationRef?: string | null; reason?: string | null; actorId?: string | null }): Promise<{ ok: boolean; reason: string }> {
  const target = targetRef.trim();
  const at = new Date().toISOString();
  if (input.outcome === "actioned") {
    const ref = (input.confirmationRef ?? "").trim();
    if (!ref) return { ok: false, reason: "'actioned' (content removed) REQUIRES a real confirmation reference -- a re-scan proving the target is gone. Korrith never marks a takedown removed without confirmation; it reads submitted until then." };
    await recordEvent({ orgId, source: TAKEDOWN_AGENT, type: "takedown.actioned", severity: "info", entityType: "takedown-target", entityId: target, payload: { targetRef: target, confirmationRef: ref, at } });
    await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: "takedown.actioned", entityType: "takedown-target", entityId: target, after: { confirmationRef: ref, targetRef: target, at } });
    return { ok: true, reason: `Recorded actioned (confirmed removed) for ${target}, backed by confirmation ${ref}.` };
  }
  const type = input.outcome === "acknowledged" ? "takedown.acknowledged" : input.outcome === "rejected" ? "takedown.rejected" : "takedown.no-response";
  await recordEvent({ orgId, source: TAKEDOWN_AGENT, type, severity: "info", entityType: "takedown-target", entityId: target, payload: { targetRef: target, reason: input.reason ?? null, at } });
  await recordAudit({ orgId, actorType: "user", actorId: input.actorId ?? null, action: type, entityType: "takedown-target", entityId: target, after: { targetRef: target, reason: input.reason ?? null, at } });
  return { ok: true, reason: `Recorded ${input.outcome} for ${target}.` };
}
