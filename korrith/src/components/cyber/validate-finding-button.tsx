"use client";

import { useActionState } from "react";
import { Crosshair } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { validateFindingAction, type ValidateState } from "@/app/(dashboard)/cybersecurity/finding/[id]/actions";

const ghost = { background: "transparent", border: "1px solid var(--k-line)", padding: "5px 10px", fontSize: 11, display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" } as const;

// Operator control to run a SAFE, gated, non-destructive validation probe for this finding. It is
// off unless an active-testing authorization covering the target is armed (the gate enforces this);
// otherwise it reports the gate's refusal and nothing runs.
export function ValidateFindingButton({ insightId }: { insightId: string }) {
  const [state, formAction, isPending] = useActionState<ValidateState, FormData>(validateFindingAction, null);
  return (
    <form action={formAction} data-validate-finding className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="insightId" value={insightId} />
      <select name="environment" defaultValue="staging" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "4px 6px", fontSize: 11 }}>
        <option value="staging">staging</option>
        <option value="production">production</option>
      </select>
      <button type="submit" data-validate-submit disabled={isPending} style={{ ...ghost, color: "var(--k-amber)", borderColor: "var(--k-amber)", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <Crosshair size={12} />} {isPending ? "probing" : "run safe validation"}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-faint)", flexBasis: "100%", lineHeight: 1.5 }}>{state.message}</span> : null}
    </form>
  );
}
