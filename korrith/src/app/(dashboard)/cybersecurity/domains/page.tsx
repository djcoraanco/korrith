import { ArrowLeft, ShieldCheck, Network, ClipboardCheck, ShieldAlert } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { challengeHost, challengeFileUrl } from "@/lib/domain-verify";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";
import { DomainVerifyPanel, type DomainView } from "@/components/cyber/domain-verify-panel";
import { ApproveRootButton } from "@/components/cyber/approve-root-button";

/*
 * Domain authorization, profile aware. A client sees and verifies only its own
 * domains; the operator (estate) sees the verification status across every
 * client, the additional-root approval queue, and the re-check failures. Every
 * value is real: the status is the live gate on scanning, and a verified domain
 * is backed by a captured evidence record. Branded nav-loader on navigation.
 */
function obj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}
function fmt(d: Date | null): string | null {
  return d ? d.toISOString().slice(0, 16).replace("T", " ") + " UTC" : null;
}

type DomainRow = {
  id: string;
  name: string;
  verificationStatus: string;
  verificationKind: string;
  verificationMethod: string | null;
  verificationToken: string | null;
  rootApproval: string | null;
  verifiedAt: Date | null;
  verificationEvidence: unknown;
};

function toView(d: DomainRow): DomainView {
  const ev = obj(d.verificationEvidence);
  return {
    id: d.id,
    name: d.name,
    status: d.verificationStatus,
    kind: d.verificationKind,
    method: d.verificationMethod,
    token: d.verificationToken,
    rootApproval: d.rootApproval,
    challengeHost: challengeHost(d.name),
    fileUrl: challengeFileUrl(d.name),
    verifiedAt: fmt(d.verifiedAt),
    evidence: ev ? { resolver: ev.resolver as string | undefined, method: ev.method as string | undefined, note: ev.note as string | undefined } : null,
  };
}

export default async function DomainsPage({ searchParams }: { searchParams: Promise<{ domain?: string }> }) {
  const tenant = await requireTenant();
  const scope = await getActiveScope(tenant);
  const { domain: focusId } = await searchParams;

  // FOCUSED single-website view: the per-website Verify button routes here with its own
  // domain id. The existing verification page, scoped to that one domain, on either
  // profile (a client may only focus its own domains). This is the per-website
  // verification page that scales: each website links to its own, no shared banner.
  if (focusId) {
    const d = await prisma.domain.findFirst({
      where: { id: focusId, orgId: tenant.orgId, ...(scope.kind === "client" ? { site: { clientId: scope.clientId } } : {}) },
    });
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-domains-page data-domains-focus={focusId}>
        <NavLink href="/cybersecurity/domains" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-blue)" }}>
          <ArrowLeft size={13} /> all domains
        </NavLink>
        <Panel icon={ShieldCheck} title={`Domain verification${d ? ` · ${d.name}` : ""}`}>
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
            Add the DNS TXT record below at your DNS provider, then run the live check. Only a confirmed check verifies this website; until then it is never scanned.
          </div>
          {d ? (
            <DomainVerifyPanel domain={toView(d)} />
          ) : (
            <div className="px-4 py-6 font-mono" data-domains-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
              That website was not found, or you do not have access to it.
            </div>
          )}
        </Panel>
      </div>
    );
  }

  const domains = await prisma.domain.findMany({
    where: scope.kind === "client" ? { orgId: tenant.orgId, site: { clientId: scope.clientId } } : { orgId: tenant.orgId },
    include: { site: { select: { clientId: true, client: { select: { name: true } } } } },
    orderBy: [{ verificationStatus: "asc" }, { name: "asc" }],
  });

  if (scope.kind === "client") {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-domains-page>
        <NavLink href="/cybersecurity" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-blue)" }}>
          <ArrowLeft size={13} /> back to cybersecurity
        </NavLink>
        <Panel icon={ShieldCheck} title={`Domain verification · ${scope.clientName}`}>
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
            A domain must prove ownership before Korrith will scan it. Verify with a DNS TXT record (primary) or a well-known file (fallback). Only a confirmed check verifies a domain; unverified domains are never scanned.
          </div>
          {domains.length === 0 ? (
            <div className="px-4 py-6 font-mono" data-domains-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
              No domains registered yet. Add a site to register its domain, then verify it here.
            </div>
          ) : (
            domains.map((d) => <DomainVerifyPanel key={d.id} domain={toView(d)} />)
          )}
        </Panel>
      </div>
    );
  }

  // Estate oversight.
  const pendingApproval = domains.filter((d) => d.verificationKind === "additional-root" && d.rootApproval === "pending-approval");
  const recheckFailures = domains.filter((d) => d.verificationStatus === "recheck_failed");
  const verifiedCount = domains.filter((d) => d.verificationStatus === "verified").length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-domains-page>
      <NavLink href="/cybersecurity" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-blue)" }}>
        <ArrowLeft size={13} /> back to cybersecurity
      </NavLink>

      <Panel
        icon={Network}
        title="Domain verification · estate oversight"
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{verifiedCount} / {domains.length} verified</span>}
      >
        <div style={{ overflowX: "auto" }}>
          <table className="font-mono" style={{ width: "100%", borderCollapse: "collapse", fontSize: 11.5 }}>
            <thead>
              <tr style={{ color: "var(--k-faint)", textAlign: "left" }}>
                <th style={{ padding: "8px 12px", fontWeight: 500 }}>client</th>
                <th style={{ padding: "8px 12px", fontWeight: 500 }}>domain</th>
                <th style={{ padding: "8px 12px", fontWeight: 500 }}>status</th>
                <th style={{ padding: "8px 12px", fontWeight: 500 }}>kind</th>
                <th style={{ padding: "8px 12px", fontWeight: 500 }}>method</th>
                <th style={{ padding: "8px 12px", fontWeight: 500 }}>verified</th>
              </tr>
            </thead>
            <tbody>
              {domains.map((d) => {
                const tone = d.verificationStatus === "verified" ? "var(--k-green)" : d.verificationStatus === "pending" ? "var(--k-amber)" : "var(--k-red)";
                return (
                  <tr key={d.id} data-domain-row data-domain-name={d.name} style={{ borderTop: "1px solid var(--k-line)", color: "var(--k-sub)" }}>
                    <td style={{ padding: "9px 12px" }}>{d.site.client?.name ?? "n/a"}</td>
                    <td style={{ padding: "9px 12px", color: "var(--k-text)", wordBreak: "break-all" }}>{d.name}</td>
                    <td style={{ padding: "9px 12px", color: tone }} data-domain-status={d.verificationStatus}>{d.verificationStatus.replace("_", " ")}</td>
                    <td style={{ padding: "9px 12px" }}>{d.verificationKind}</td>
                    <td style={{ padding: "9px 12px" }}>{d.verificationMethod ?? "n/a"}</td>
                    <td style={{ padding: "9px 12px", color: "var(--k-faint)" }}>{fmt(d.verifiedAt) ?? "n/a"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel
        icon={ClipboardCheck}
        title="Additional-root approval queue"
        right={<span className="font-mono" style={{ fontSize: 11, color: pendingApproval.length ? "var(--k-amber)" : "var(--k-faint)" }}>{pendingApproval.length} awaiting</span>}
      >
        {pendingApproval.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-approval-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No additional roots awaiting approval. A client may self-serve one root; further roots land here for operator approval.
          </div>
        ) : (
          pendingApproval.map((d) => (
            <div key={d.id} data-approval-row data-domain-name={d.name} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span style={{ fontSize: 13, color: "var(--k-text)" }}>{d.name}</span>
                <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>{d.site.client?.name ?? ""}</span>
              </div>
              <ApproveRootButton domainId={d.id} />
            </div>
          ))
        )}
      </Panel>

      <Panel
        icon={ShieldAlert}
        title="Re-check failures"
        right={<span className="font-mono" style={{ fontSize: 11, color: recheckFailures.length ? "var(--k-red)" : "var(--k-faint)" }}>{recheckFailures.length}</span>}
      >
        {recheckFailures.length === 0 ? (
          <div className="px-4 py-5 font-mono" data-recheck-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No re-check failures. A previously verified domain whose token goes missing drops out of verified and stops being scanned, and would appear here.
          </div>
        ) : (
          recheckFailures.map((d) => (
            <div key={d.id} data-recheck-row data-domain-name={d.name} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderTop: "1px solid var(--k-line)" }}>
              <span style={{ fontSize: 13, color: "var(--k-text)" }}>{d.name}</span>
              <span style={{ fontSize: 10.5, color: "var(--k-red)" }}>token no longer found · scanning stopped</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}
