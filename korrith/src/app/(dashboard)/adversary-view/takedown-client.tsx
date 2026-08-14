"use client";

import { useActionState } from "react";

import { authorizeTakedownAction, submitTakedownAction, recordTakedownOutcomeAction, type TakedownActionState } from "./actions";
import type { TakedownLifecycleState } from "@/lib/agents/takedown-request";

/*
 * D6 -- the takedown action controls. THE SEND IS A DELIBERATE HUMAN-AUTHORIZED ACTION IN A CLIENT'S NAME,
 * NOT AN AUTO-FIRE: a takedown must be explicitly AUTHORIZED (an operator types their name) before it can even
 * be recorded as submitted, and the authorizer is shown once done. Korrith transmits nothing; these record the
 * human-authorized lifecycle transitions. The controls advance strictly with the lifecycle state.
 */

const initial: TakedownActionState = null;
const mono = "font-mono";
const inputStyle = { fontSize: 11, color: "var(--k-text)", background: "var(--k-panel-2, rgba(255,255,255,0.02))", border: "1px solid var(--k-line)", borderRadius: 4, padding: "5px 8px" } as const;
const btn = (pending: boolean) => ({ alignSelf: "flex-start" as const, fontSize: 11.5, color: "var(--k-on-blue)", background: "var(--k-blue)", border: "1px solid var(--k-blue)", borderRadius: 4, padding: "5px 11px", cursor: pending ? "default" : "pointer", opacity: pending ? 0.6 : 1 });
const ghostBtn = (pending: boolean) => ({ fontSize: 10.5, color: "var(--k-text)", background: "transparent", border: "1px solid var(--k-line)", borderRadius: 4, padding: "4px 9px", cursor: pending ? "default" : "pointer", opacity: pending ? 0.6 : 1 });

function Result({ state }: { state: TakedownActionState }) {
  if (!state) return null;
  return <span data-takedown-result className={mono} style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)", lineHeight: 1.5 }}>{state.message}</span>;
}

// prepared -> authorize the send (a deliberate human authorization; the gate).
function AuthorizeForm({ targetRef }: { targetRef: string }) {
  const [state, action, pending] = useActionState(authorizeTakedownAction, initial);
  return (
    <form action={action} data-takedown-authorize style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
      <input type="hidden" name="targetRef" value={targetRef} />
      <span className={mono} style={{ fontSize: 10, color: "var(--k-faint)", flexBasis: "100%" }}>A takedown send is a deliberate action in the client&rsquo;s name. Authorize it explicitly — Korrith does not auto-send.</span>
      <input name="authorizedBy" required placeholder="Authorized by (name / title)" className={mono} style={inputStyle} />
      <button type="submit" disabled={pending} className={mono} style={btn(pending)}>{pending ? "Authorizing…" : "Authorize send"}</button>
      <Result state={state} />
    </form>
  );
}

// authorized -> record the submission (only reachable after authorization; a human submitted the request).
function SubmitForm({ targetRef, authorizedBy }: { targetRef: string; authorizedBy: string }) {
  const [state, action, pending] = useActionState(submitTakedownAction, initial);
  return (
    <form action={action} data-takedown-submit style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
      <input type="hidden" name="targetRef" value={targetRef} />
      <span className={mono} style={{ fontSize: 10, color: "var(--k-green)", flexBasis: "100%" }}>✓ Send authorized by {authorizedBy}. Submit the prepared request to the abuse desk, then record it.</span>
      <input name="submittedBy" required placeholder="Submitted by (name / title)" className={mono} style={inputStyle} />
      <button type="submit" disabled={pending} className={mono} style={btn(pending)}>{pending ? "Recording…" : "Record submitted"}</button>
      <Result state={state} />
    </form>
  );
}

// submitted / acknowledged -> record an outcome. "actioned" (removed) REQUIRES a confirmation reference.
function OutcomeForm({ targetRef }: { targetRef: string }) {
  const [state, action, pending] = useActionState(recordTakedownOutcomeAction, initial);
  return (
    <form action={action} data-takedown-outcome style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}>
      <input type="hidden" name="targetRef" value={targetRef} />
      <span className={mono} style={{ fontSize: 10, color: "var(--k-faint)", flexBasis: "100%" }}>Record an outcome. &ldquo;Removed&rdquo; requires a confirmation reference — a re-scan proving the target is gone. Until confirmed, this reads submitted, never removed.</span>
      <input name="confirmationRef" placeholder="Confirmation ref (re-scan id) — required to mark removed" className={mono} style={{ ...inputStyle, flex: "1 1 240px" }} />
      <button type="submit" name="outcome" value="actioned" disabled={pending} className={mono} style={btn(pending)}>Mark removed (confirmed)</button>
      <button type="submit" name="outcome" value="acknowledged" disabled={pending} className={mono} style={ghostBtn(pending)}>acknowledged</button>
      <button type="submit" name="outcome" value="rejected" disabled={pending} className={mono} style={ghostBtn(pending)}>rejected</button>
      <button type="submit" name="outcome" value="no-response" disabled={pending} className={mono} style={ghostBtn(pending)}>no response</button>
      <Result state={state} />
    </form>
  );
}

export function TakedownActions({ targetRef, lifecycle }: { targetRef: string; lifecycle: TakedownLifecycleState }) {
  switch (lifecycle.state) {
    case "prepared":
      return <AuthorizeForm targetRef={targetRef} />;
    case "authorized":
      return <SubmitForm targetRef={targetRef} authorizedBy={lifecycle.authorizedBy} />;
    case "submitted":
    case "acknowledged":
      return <OutcomeForm targetRef={targetRef} />;
    default:
      // actioned / rejected / no-response are terminal; the state is rendered by the panel, no further action.
      return null;
  }
}
