import { Lightbulb, ArrowRight } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * The "Argus recommends" dashboard entry point. A light, presentational link card (it does no heavy
 * computation on the dashboard) that routes to the full /recommendations page, parity with how the
 * dashboard Argus insight rows already link out. Present on BOTH profiles; the register of the copy
 * is set by the caller so a client reads plain language and the estate reads operator framing.
 */
export function ArgusRecommendsCard({ register }: { register: "operator" | "client" }) {
  const blurb =
    register === "client"
      ? "A prioritized, plain-language action list: what to fix now, what to look into, and what Argus anticipates next on your scope."
      : "A prioritized, forward-looking action list across the portfolio: remediate now, assess deeper, validate (gated, propose-only), and anticipate the next moves.";
  return (
    <Panel icon={Lightbulb} title="Argus recommends">
      <NavLink
        href="/recommendations"
        data-argus-recommends-card
        className="font-mono"
        style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "14px 18px", color: "var(--k-text)" }}
      >
        <span style={{ fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6, flex: 1 }}>{blurb}</span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-cyan)", whiteSpace: "nowrap" }}>
          open recommendations <ArrowRight size={13} />
        </span>
      </NavLink>
    </Panel>
  );
}
