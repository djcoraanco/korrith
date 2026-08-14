import { CheckCircle2 } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";

/*
 * Resolved-findings link for the Cybersecurity header, on BOTH profiles (so the dedicated resolved
 * view renders identically for the estate and every client). A NavLink so the move shows the same
 * branded nav-loader as the rest of the app. Reaches the profile-aware resolved page (a client
 * sees only its own resolved findings, the estate sees the portfolio roll-up).
 */
const linkStyle = {
  background: "transparent",
  color: "var(--k-blue)",
  border: "1px solid var(--k-line)",
  fontSize: 12,
  fontWeight: 500,
  textDecoration: "none",
} as const;

export function ResolvedLink() {
  return (
    <NavLink href="/cybersecurity/resolved" className="flex items-center gap-1.5 px-3 py-1.5 font-mono" style={linkStyle}>
      <CheckCircle2 size={13} /> Resolved
    </NavLink>
  );
}
