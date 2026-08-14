"use client";

import { ArrowUpRight } from "lucide-react";

import { useNavLoading } from "@/components/loader/nav-loading";
import { openClientCyberAction } from "@/app/(dashboard)/cybersecurity/actions";

/*
 * The "open" control on the estate "Clients at risk" list. Opening a client switches
 * the active profile and routes to its cyber view, so it must fire the SAME branded
 * nav-loader every other route transition uses (NavLink). It calls nav.show() on click
 * before the form submits, so the transition shows the loader instead of appearing to
 * stall; the loader clears when the new route/profile commits.
 */
export function OpenClientButton({ clientId }: { clientId: string }) {
  const nav = useNavLoading();
  return (
    <form action={openClientCyberAction} onSubmit={() => nav?.show()}>
      <input type="hidden" name="clientId" value={clientId} />
      <button
        type="submit"
        data-open-client
        className="font-mono"
        style={{ display: "flex", alignItems: "center", gap: 4, background: "transparent", color: "var(--k-blue)", border: "1px solid var(--k-line)", padding: "4px 9px", fontSize: 11, cursor: "pointer" }}
      >
        open <ArrowUpRight size={12} />
      </button>
    </form>
  );
}
