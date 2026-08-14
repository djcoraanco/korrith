"use client";

import { useActionState } from "react";
import { RefreshCw } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { refreshNewsAction, type RefreshNewsState } from "@/app/(dashboard)/news/actions";

const ghost = { background: "transparent", border: "1px solid var(--k-line)", padding: "5px 10px", fontSize: 11, display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" } as const;

// Operator-only "refresh now": fetches the selected region's feed through the same gated engine the
// scheduler uses. Honest message on completion (including "not configured" when there is no key).
export function RefreshNewsButton({ region }: { region: string }) {
  const [state, formAction, isPending] = useActionState<RefreshNewsState, FormData>(refreshNewsAction, null);
  return (
    <form action={formAction} data-news-refresh className="font-mono" style={{ display: "inline-flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="region" value={region} />
      <button type="submit" data-news-refresh-submit disabled={isPending} style={{ ...ghost, color: "var(--k-cyan)", borderColor: "var(--k-cyan)", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <RefreshCw size={12} />} {isPending ? "refreshing" : "refresh now"}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-faint)", lineHeight: 1.5 }}>{state.message}</span> : null}
    </form>
  );
}
