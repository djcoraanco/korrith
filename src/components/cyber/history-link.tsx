import { History } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";

/*
 * Sweep-history link for the Cybersecurity header, on both profiles. A NavLink so
 * the move shows the same branded nav-loader as the rest of the app. Reaches the
 * profile-aware history page (a client sees its own sweeps, the estate sees all).
 */
const linkStyle = {
  background: "transparent",
  color: "var(--k-blue)",
  border: "1px solid var(--k-line)",
  fontSize: 12,
  fontWeight: 500,
  textDecoration: "none",
} as const;

export function HistoryLink() {
  return (
    <NavLink href="/cybersecurity/history" className="flex items-center gap-1.5 px-3 py-1.5 font-mono" style={linkStyle}>
      <History size={13} /> History
    </NavLink>
  );
}
