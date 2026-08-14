"use client";

import * as React from "react";
import { useActionState } from "react";
import { Trash2, TriangleAlert } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { deleteSiteAction, type DeleteSiteState } from "@/app/(dashboard)/websites/actions";

/*
 * Delete a site, shared by the estate /websites list and a client profile's site
 * list. Destructive and cascading, so it requires a confirm step: the first click
 * reveals "delete <name> and its findings?" with confirm and cancel. On confirm
 * it shows the branded loader and posts the real delete action, which removes the
 * site, its domain, and its findings and scans; the row then disappears, which is
 * the confirmation. Any error is surfaced inline with a retry. Scoped to the
 * caller's org by the action.
 */
const ghost = {
  background: "transparent",
  border: "1px solid var(--k-line)",
  padding: "3px 8px",
  fontSize: 11,
  display: "inline-flex",
  alignItems: "center",
  gap: 5,
} as const;

export function DeleteSiteButton({ siteId, siteName }: { siteId: string; siteName: string }) {
  const [state, formAction, isPending] = useActionState<DeleteSiteState, FormData>(deleteSiteAction, null);
  const [confirming, setConfirming] = React.useState(false);
  const inflight = React.useRef(false);

  React.useEffect(() => {
    if (!isPending) inflight.current = false;
  }, [isPending]);

  const onAction = (formData: FormData) => {
    if (inflight.current) return; // drop a second confirm already in flight
    inflight.current = true;
    formAction(formData);
  };

  if (state && !state.ok && !isPending) {
    return (
      <span className="font-mono" data-site-delete-error style={{ fontSize: 10.5, color: "var(--k-red)", display: "inline-flex", alignItems: "center", gap: 6 }}>
        <TriangleAlert size={11} /> {state.message}
        <button type="button" onClick={() => setConfirming(true)} className="font-mono" style={{ ...ghost, color: "var(--k-blue)", cursor: "pointer" }}>
          retry
        </button>
      </span>
    );
  }

  if (!confirming) {
    return (
      <button type="button" data-site-delete onClick={() => setConfirming(true)} className="font-mono" style={{ ...ghost, color: "var(--k-faint)", cursor: "pointer" }} title={`Delete ${siteName}`}>
        <Trash2 size={12} /> delete
      </button>
    );
  }

  return (
    <form action={onAction} className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
      <input type="hidden" name="id" value={siteId} />
      <span style={{ fontSize: 10.5, color: "var(--k-sub)" }}>delete {siteName} and its findings?</span>
      <button type="submit" data-site-delete-confirm disabled={isPending} className="font-mono" style={{ ...ghost, color: "var(--k-red)", borderColor: "var(--k-red)", cursor: isPending ? "default" : "pointer", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <Trash2 size={11} />} {isPending ? "deleting" : "confirm"}
      </button>
      <button type="button" onClick={() => setConfirming(false)} disabled={isPending} className="font-mono" style={{ ...ghost, color: "var(--k-faint)", cursor: isPending ? "default" : "pointer" }}>
        cancel
      </button>
    </form>
  );
}
