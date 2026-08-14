"use client";

import { useFormStatus } from "react-dom";
import { Server, Loader2 } from "lucide-react";

import { assignEstateHostAction } from "@/app/(dashboard)/cybersecurity/actions";

/*
 * The resolution for a "no assigned host" finding lives on the finding itself:
 * assigning the site to the estate host links its real host posture, and the
 * coherence pass then supersedes the finding. Same action as the Layer 2 panel,
 * surfaced where the operator reads the problem.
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
        background: "transparent",
        color: "var(--k-blue)",
        border: "1px solid var(--k-line)",
        padding: "5px 11px",
        fontSize: 11.5,
        cursor: pending ? "default" : "pointer",
        opacity: pending ? 0.7 : 1,
      }}
    >
      {pending ? <Loader2 size={12} className="animate-spin" /> : <Server size={12} />}
      {pending ? "assigning" : "assign to estate host"}
    </button>
  );
}

export function AssignHostButton({ siteId }: { siteId: string }) {
  return (
    <form action={assignEstateHostAction}>
      <input type="hidden" name="siteId" value={siteId} />
      <Submit />
    </form>
  );
}
