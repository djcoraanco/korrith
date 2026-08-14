"use client";

import * as React from "react";
import { useActionState } from "react";
import { Trash2, TriangleAlert } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { deleteAgentAction, type DeleteAgentState } from "@/app/(dashboard)/agents/actions";

/*
 * Delete a custom agent (operator/estate surface). Rendered only on custom rows;
 * builtins never get this control, and the server action refuses a delete that
 * targets a builtin regardless. Destructive, so it requires a confirm step: the
 * first click reveals "delete <name>?" with confirm and cancel. On confirm it shows
 * the branded loader and posts the real delete action, which removes the agent's
 * registration and its heartbeat trail; the row then disappears and the counts
 * correct themselves, which is the confirmation. Any error is surfaced inline.
 */
const ghost = {
  background: "transparent",
  border: "1px solid var(--k-line)",
  padding: "4px 9px",
  fontSize: 11,
  display: "inline-flex",
  alignItems: "center",
  gap: 5,
} as const;

export function DeleteAgentButton({ agentId, agentName }: { agentId: string; agentName: string }) {
  const [state, formAction, isPending] = useActionState<DeleteAgentState, FormData>(deleteAgentAction, null);
  const [confirming, setConfirming] = React.useState(false);
  const inflight = React.useRef(false);

  React.useEffect(() => {
    if (!isPending) inflight.current = false;
  }, [isPending]);

  const onAction = (formData: FormData) => {
    if (inflight.current) return;
    inflight.current = true;
    formAction(formData);
  };

  if (state && !state.ok && !isPending) {
    return (
      <span className="font-mono" data-agent-delete-error style={{ fontSize: 10.5, color: "var(--k-red)", display: "inline-flex", alignItems: "center", gap: 6 }}>
        <TriangleAlert size={11} /> {state.message}
        <button type="button" onClick={() => setConfirming(true)} className="font-mono" style={{ ...ghost, color: "var(--k-blue)", cursor: "pointer" }}>
          retry
        </button>
      </span>
    );
  }

  if (!confirming) {
    return (
      <button type="button" data-agent-delete onClick={() => setConfirming(true)} className="font-mono" style={{ ...ghost, color: "var(--k-faint)", cursor: "pointer" }} title={`Delete ${agentName}`}>
        <Trash2 size={12} /> delete
      </button>
    );
  }

  return (
    <form action={onAction} className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
      <input type="hidden" name="agentId" value={agentId} />
      <span style={{ fontSize: 10.5, color: "var(--k-sub)" }}>delete {agentName}?</span>
      <button type="submit" data-agent-delete-confirm disabled={isPending} className="font-mono" style={{ ...ghost, color: "var(--k-red)", borderColor: "var(--k-red)", cursor: isPending ? "default" : "pointer", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <Trash2 size={11} />} {isPending ? "deleting" : "confirm"}
      </button>
      <button type="button" onClick={() => setConfirming(false)} disabled={isPending} className="font-mono" style={{ ...ghost, color: "var(--k-faint)", cursor: isPending ? "default" : "pointer" }}>
        cancel
      </button>
    </form>
  );
}
