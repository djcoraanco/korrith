"use client";

import { useActionState } from "react";
import { BadgeCheck, TriangleAlert } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { approveRootAction, type ApproveState } from "@/app/(dashboard)/cybersecurity/domains/actions";

/*
 * Operator approval for an additional root, on the estate oversight page. Posts
 * the real approval action; approval alone does not verify the domain, the owner
 * must still pass the live token check.
 */
const ghost = {
  background: "transparent",
  border: "1px solid var(--k-blue)",
  padding: "4px 10px",
  fontSize: 11,
  display: "inline-flex",
  alignItems: "center",
  gap: 6,
  cursor: "pointer",
} as const;

export function ApproveRootButton({ domainId }: { domainId: string }) {
  const [state, formAction, isPending] = useActionState<ApproveState, FormData>(approveRootAction, null);
  if (state?.ok) {
    return <span className="font-mono" data-root-approved style={{ fontSize: 10.5, color: "var(--k-green)", display: "inline-flex", alignItems: "center", gap: 5 }}><BadgeCheck size={12} /> approved</span>;
  }
  return (
    <form action={formAction} className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="domainId" value={domainId} />
      <button type="submit" data-root-approve disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", opacity: isPending ? 0.7 : 1, cursor: isPending ? "default" : "pointer" }}>
        {isPending ? <InlineLoader size={11} /> : <BadgeCheck size={12} />} {isPending ? "approving" : "approve root"}
      </button>
      {state && !state.ok && !isPending ? (
        <span style={{ fontSize: 10.5, color: "var(--k-red)", display: "inline-flex", alignItems: "center", gap: 5 }}><TriangleAlert size={11} /> {state.message}</span>
      ) : null}
    </form>
  );
}
