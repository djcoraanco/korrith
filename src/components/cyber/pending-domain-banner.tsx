import { ShieldAlert, ArrowRight } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";

/*
 * Pending-domain banner, shown on both profiles wherever a domain in the active
 * scope is not yet verified. An unverified domain is never scanned, so the banner
 * surfaces it prominently with a clear call to action to verify ownership. It
 * renders nothing once every in-scope domain is verified, so it clears itself.
 */
export function PendingDomainBanner({ domains }: { domains: string[] }) {
  if (domains.length === 0) return null;
  const first = domains[0];
  const more = domains.length - 1;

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
        <b style={{ fontWeight: 600 }}>{first}</b> is not verified.{" "}
        <span style={{ color: "var(--k-sub)" }}>
          Verify ownership to begin scanning.{more > 0 ? ` ${more} more domain${more === 1 ? "" : "s"} pending.` : ""}
        </span>
      </span>
      <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 12, fontWeight: 500, color: "var(--k-blue)", flex: "none" }}>
        Verify <ArrowRight size={13} />
      </span>
    </NavLink>
  );
}
