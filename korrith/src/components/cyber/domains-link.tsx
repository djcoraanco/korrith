import { ShieldCheck } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";

/*
 * Domain-verification link for the Cybersecurity header, on both profiles. A
 * NavLink so the move shows the branded nav-loader. Reaches the profile-aware
 * domains page (a client verifies its own domains; the estate oversees all).
 */
const linkStyle = {
  background: "transparent",
  color: "var(--k-blue)",
  border: "1px solid var(--k-line)",
  fontSize: 12,
  fontWeight: 500,
  textDecoration: "none",
} as const;

export function DomainsLink() {
  return (
    <NavLink href="/cybersecurity/domains" className="flex items-center gap-1.5 px-3 py-1.5 font-mono" style={linkStyle}>
      <ShieldCheck size={13} /> Domains
    </NavLink>
  );
}
