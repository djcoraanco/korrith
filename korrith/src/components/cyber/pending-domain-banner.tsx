import { ShieldAlert, ArrowRight } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";

/*
 * Pending-domain banner, shown on both profiles wherever a domain in the active
 * scope is not yet verified. It is a SUMMARY ONLY ("N websites pending verification")
 * that links to the list where each website carries its own per-row Verify button: the
 * actionable verify is per website, not the banner, so it scales to any number of
 * unverified websites. It renders nothing once every in-scope domain is verified.
 */
export function PendingDomainBanner({ domains }: { domains: string[] }) {
  if (domains.length === 0) return null;
  const n = domains.length;

  return (
    <NavLink
      href="/cybersecurity/domains"
      data-pending-domain-banner
      className="font-mono"
      style={{
        display: "flex",
        alignItems: "center",
        gap: 10,
        padding: "10px 14px",
        background: "var(--k-panel)",
        border: "1px solid var(--k-amber)",
        textDecoration: "none",
      }}
    >
      <ShieldAlert size={16} color="var(--k-amber)" style={{ flex: "none" }} />
      <span style={{ flex: 1, fontSize: 12, color: "var(--k-text)", lineHeight: 1.5 }}>
        <b style={{ fontWeight: 600 }}>{n} website{n === 1 ? "" : "s"} pending verification.</b>{" "}
        <span style={{ color: "var(--k-sub)" }}>
          An unverified website is never scanned. Open the list to verify each one.
        </span>
      </span>
      <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 12, fontWeight: 500, color: "var(--k-blue)", flex: "none" }}>
        View list <ArrowRight size={13} />
      </span>
    </NavLink>
  );
}
