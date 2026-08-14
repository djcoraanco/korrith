"use client";

import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import { ShieldOff, Loader2, CircleCheck, TriangleAlert } from "lucide-react";

import { acceptRiskAction, type AcceptRiskState } from "@/app/(dashboard)/cybersecurity/actions";

/*
 * Accept a finding as a documented risk. A written rationale is required (the server
 * action refuses without one), so this reveals a rationale field before submitting.
 * Accepting moves the finding to the accepted state: out of the open count and tiles,
 * but kept in the accepted-risks view and fully auditable, never silent suppression.
 * Tokens only; sentence case.
 */
function Submit() {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      disabled={pending}
      className="font-mono"
      style={{ display: "flex", alignItems: "center", gap: 5, background: "transparent", color: "var(--k-amber)", border: "1px solid var(--k-line)", padding: "5px 11px", fontSize: 11.5, fontWeight: 500, cursor: pending ? "default" : "pointer", opacity: pending ? 0.7 : 1 }}
    >
      {pending ? <Loader2 size={12} className="animate-spin" /> : <ShieldOff size={12} />}
      {pending ? "accepting" : "accept risk"}
    </button>
  );
}

export function AcceptRiskButton({ insightId }: { insightId: string }) {
  const [state, action] = useActionState<AcceptRiskState, FormData>(acceptRiskAction, null);
  const [open, setOpen] = useState(false);

  if (state?.ok) {
    return (
      <span className="font-mono" style={{ display: "flex", alignItems: "center", gap: 5, color: "var(--k-green)", fontSize: 11.5 }}>
        <CircleCheck size={13} /> {state.message}
      </span>
    );
  }

  if (!open) {
    return (
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="font-mono"
        style={{ display: "flex", alignItems: "center", gap: 5, background: "transparent", color: "var(--k-amber)", border: "1px solid var(--k-line)", padding: "5px 11px", fontSize: 11.5, fontWeight: 500, cursor: "pointer" }}
      >
        <ShieldOff size={12} /> accept risk
      </button>
    );
  }

  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 280 }}>
      <input type="hidden" name="insightId" value={insightId} />
      <textarea
        name="rationale"
        required
        minLength={10}
        rows={3}
        placeholder="Why is this risk being accepted? (required, documented and auditable)"
        className="font-mono"
        style={{ fontSize: 11.5, color: "var(--k-text)", background: "var(--k-bg)", border: "1px solid var(--k-line)", padding: "7px 9px", resize: "vertical", lineHeight: 1.5 }}
      />
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <Submit />
        <button type="button" onClick={() => setOpen(false)} className="font-mono" style={{ background: "transparent", color: "var(--k-faint)", border: "none", fontSize: 11, cursor: "pointer" }}>
          cancel
        </button>
        {state && !state.ok ? (
          <span className="font-mono" style={{ display: "flex", alignItems: "center", gap: 4, color: "var(--k-red)", fontSize: 11 }}>
            <TriangleAlert size={12} /> {state.message}
          </span>
        ) : null}
      </div>
      <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.5 }}>
        Documented risk acceptance, not remediation. Recorded with your identity and the time, kept in the accepted-risks view, and fully auditable.
      </span>
    </form>
  );
}
