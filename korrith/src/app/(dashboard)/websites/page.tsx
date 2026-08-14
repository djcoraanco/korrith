import { Globe, Plus, ArrowUpRight } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { Panel } from "@/components/instrument/instrument";
import { statusTone } from "@/components/instrument/forms";
import { NavLink } from "@/components/loader/nav-link";
import { NewSiteForm } from "@/components/websites/new-site-form";
import { DeleteSiteButton } from "@/components/websites/delete-site-button";
import { WebsiteVerifyChip } from "@/components/cyber/website-verify-chip";

export default async function WebsitesPage() {
  const t = await requireOperator();
  const [sites, clients, assets] = await Promise.all([
    prisma.site.findMany({
      where: { orgId: t.orgId },
      include: { domain: true, client: true, asset: true },
      orderBy: { createdAt: "desc" },
    }),
    prisma.client.findMany({ where: { orgId: t.orgId }, orderBy: { name: "asc" } }),
    prisma.asset.findMany({ where: { orgId: t.orgId }, orderBy: { name: "asc" } }),
  ]);

  return (
    <>
      <Panel
        icon={Globe}
        title="Websites"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            {sites.length} sites
          </span>
        }
      >
        {sites.length === 0 ? (
          <div className="px-5 py-10 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No sites yet. Add one below.
          </div>
        ) : (
          sites.map((s, i) => (
            <div
              key={s.id}
              className="flex flex-wrap items-center gap-3 px-5 py-3"
              style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}
            >
              <NavLink href={`/websites/${s.id}`} className="flex items-center gap-3" style={{ flex: "1 1 280px", minWidth: 0 }}>
                <span style={{ width: 7, height: 7, borderRadius: 9, background: statusTone(s.status) }} />
                <span style={{ fontSize: 14, flex: 1, color: "var(--k-text)" }}>{s.name}</span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
                  {s.domain?.name ?? "no domain"}
                </span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", width: 110, textAlign: "right" }}>
                  {s.client.name}
                </span>
                <ArrowUpRight size={14} color="var(--k-faint)" />
              </NavLink>
              {/* Per-website verification: status chip + its own scoped Verify button. */}
              <WebsiteVerifyChip domain={s.domain} />
              <DeleteSiteButton siteId={s.id} siteName={s.name} />
            </div>
          ))
        )}
      </Panel>

      <Panel icon={Plus} title="New site">
        {clients.length === 0 ? (
          <div className="px-5 py-6 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            Add a client first, then attach sites to it.
          </div>
        ) : (
          <NewSiteForm
            clients={clients.map((c) => ({ id: c.id, name: c.name }))}
            assets={assets.map((a) => ({ id: a.id, name: a.name }))}
          />
        )}
      </Panel>
    </>
  );
}
