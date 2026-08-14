import { ShieldCheck, ShieldQuestion, ArrowRight } from "lucide-react";

import { NavLink } from "@/components/loader/nav-link";
import { websiteVerifyView } from "@/lib/domain-verify";

/*
 * Per-website verification affordance: a clear status chip and, when the website is
 * not yet verified, its own scoped Verify button routing to that website's own
 * verification page. This scales to any number of unverified websites: each row carries
 * its own unambiguous control, so no shared banner is needed for the action. Renders
 * nothing when the website has no domain yet. Generic by scope: every website, current
 * or future, gets this automatically from its real verification status.
 */
export function WebsiteVerifyChip({ domain }: { domain: { id: string; verificationStatus: string } | null | undefined }) {
  const v = websiteVerifyView(domain);
  if (v.status === "no-domain") return null;
  if (v.verified) {
    return (
      <span data-website-verify-chip data-status="verified" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 10.5, color: "var(--k-green)" }}>
        <ShieldCheck size={12} /> verified
      </span>
    );
  }
  return (
    <span className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
      <span data-website-verify-chip data-status={v.status} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 10.5, color: "var(--k-amber)" }}>
        <ShieldQuestion size={12} /> pending verification
      </span>
      <NavLink
        href={v.verifyHref ?? "/cybersecurity/domains"}
        data-website-verify-button
        data-domain-id={v.domainId ?? ""}
        style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 10.5, color: "var(--k-blue)", border: "1px solid var(--k-blue)", padding: "2px 8px" }}
      >
        Verify <ArrowRight size={11} />
      </NavLink>
    </span>
  );
}
