"use client";

import { useActionState } from "react";
import { useFormStatus } from "react-dom";
import { Check, Loader2, CircleCheck, TriangleAlert } from "lucide-react";

import { approveFixAction, type ApproveFixState } from "@/app/(dashboard)/cybersecurity/actions";

/*
 * Approve fix from the priority queue. Posts the source finding to the real
 * approve-and-track action, which queues it in the Approvals page and marks the
 * finding in progress. Confirms success inline and surfaces any error, so a click
 * is never a silent no-op. Tokens only; sentence case.
 */
function Submit() {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      disabled={pending}
      className="font-mono"
      style={{
        display: "flex",
        alignItems: "center",
        gap: 5,
        background: "var(--k-blue)",
        color: "var(--k-on-blue)",
        border: "none",
        padding: "5px 11px",
        fontSize: 11.5,
        fontWeight: 500,
        cursor: pending ? "default" : "pointer",
        opacity: pending ? 0.7 : 1,
      }}
    >
      {pending ? <Loader2 size={12} className="animate-spin" /> : <Check size={12} />}
      {pending ? "queuing" : "approve fix"}
    </button>
  );
}

export function ApproveFixButton({ insightId }: { insightId: string }) {
  const [state, action] = useActionState<ApproveFixState, FormData>(approveFixAction, null);
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 4 }}>
      <form action={action}>
        <input type="hidden" name="insightId" value={insightId} />
        <Submit />
      </form>
      {state ? (
        <span
          className="font-mono"
          style={{
            display: "flex",
            alignItems: "center",
            gap: 4,
            fontSize: 10,
            color: state.ok ? "var(--k-green)" : "var(--k-red)",
          }}
        >
          {state.ok ? <CircleCheck size={11} /> : <TriangleAlert size={11} />}
          {state.message}
        </span>
      ) : null}
    </div>
  );
}
