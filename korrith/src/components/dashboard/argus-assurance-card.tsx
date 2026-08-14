import { FileCheck2, ArrowRight } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * The "Argus assurance" dashboard entry point. A light, presentational link card (no heavy
 * computation on the dashboard) routing to the /assurance page, parity with the other Argus entry
 * cards. Present on BOTH profiles; the copy register is set by the caller.
 */
export function ArgusAssuranceCard({ register }: { register: "operator" | "client" }) {
  const blurb =
    register === "client"
      ? "Audit-grade evidence of what was actually proven on your scope: the validated-exposure ledger, the closed remediation loop, and a tamper-evident evidence record."
      : "Audit-grade, tamper-evident assurance: the validated-exposure ledger, the closed find/validate/remediate/re-validate/prove loop, remediation by validated risk, and compliance evidence.";
  return (
    <Panel icon={FileCheck2} title="Argus assurance">
      <NavLink
        href="/assurance"
        data-argus-assurance-card
        className="font-mono"
        style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "14px 18px", color: "var(--k-text)" }}
      >
        <span style={{ fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6, flex: 1 }}>{blurb}</span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-cyan)", whiteSpace: "nowrap" }}>
          open assurance <ArrowRight size={13} />
        </span>
      </NavLink>
    </Panel>
  );
}
