import Link from "next/link";
import { notFound } from "next/navigation";
import { Globe, Server, Activity, Eye } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { recentEventsForEntity } from "@/lib/events";
import { insightsForEntity } from "@/lib/insights";
import { relativeTime, certExpiryLabel } from "@/lib/utils";
import { Panel } from "@/components/instrument/instrument";
import { InsightCard } from "@/components/argus/insight-card";
import { acknowledgeInsightAction, resolveInsightAction } from "@/app/(dashboard)/argus/actions";
import { LabeledInput, LabeledSelect, FormButton, statusTone } from "@/components/instrument/forms";
import { updateSiteAction, archiveSiteAction } from "../actions";

export default async function SiteDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const t = await requireOperator();
  const { id } = await params;

  const site = await prisma.site.findFirst({
    where: { id, orgId: t.orgId },
    include: { domain: true, client: true, asset: true },
  });
  if (!site) notFound();

  const [events, insights, assets] = await Promise.all([
    recentEventsForEntity(t.orgId, "site", site.id, 12),
    insightsForEntity(t.orgId, "site", site.id),
    prisma.asset.findMany({ where: { orgId: t.orgId }, orderBy: { name: "asc" } }),
  ]);

  return (
    <>
      <Panel
        icon={Globe}
        title={site.name}
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            <Link href={`/clients/${site.clientId}`} style={{ color: "var(--k-blue)" }}>
              {site.client.name}
            </Link>
          </span>
        }
      >
        <form action={updateSiteAction} className="grid gap-3 p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}>
          <input type="hidden" name="id" value={site.id} />
          <LabeledInput label="Name" name="name" defaultValue={site.name} required />
          <LabeledInput label="Label" name="label" defaultValue={site.label ?? ""} placeholder="marketing" />
          <LabeledInput label="Domain" name="domainName" defaultValue={site.domain?.name ?? ""} placeholder="example.com" />
          <LabeledInput label="URL" name="url" defaultValue={site.url ?? ""} />
          <LabeledSelect
            label="Status"
            name="status"
            defaultValue={site.status}
            options={[
              { value: "active", label: "active" },
              { value: "staging", label: "staging" },
              { value: "offline", label: "offline" },
              { value: "archived", label: "archived" },
            ]}
          />
          <LabeledSelect
            label="Asset"
            name="assetId"
            defaultValue={site.assetId ?? ""}
            options={[{ value: "", label: "none" }, ...assets.map((a) => ({ value: a.id, label: a.name }))]}
          />
          <div className="flex items-center gap-2" style={{ gridColumn: "1 / -1" }}>
            <FormButton>Save changes</FormButton>
          </div>
        </form>
        <div className="px-4 pb-4">
          <form action={archiveSiteAction}>
            <input type="hidden" name="id" value={site.id} />
            <FormButton variant="danger">Archive site</FormButton>
          </form>
        </div>
      </Panel>

      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))" }}>
        <Panel icon={Globe} title="Domain">
          <div className="px-5 py-4 font-mono" style={{ fontSize: 13, color: "var(--k-text)" }}>
            {site.domain ? (
              <>
                <div>{site.domain.name}</div>
                <div style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 4 }}>
                  {site.domain.tlsExpiresAt
                    ? certExpiryLabel(site.domain.tlsExpiresAt)
                    : "tls not checked yet"}
                </div>
              </>
            ) : (
              <span style={{ color: "var(--k-faint)" }}>no domain set</span>
            )}
          </div>
        </Panel>

        <Panel icon={Server} title="Asset">
          <div className="px-5 py-4 font-mono" style={{ fontSize: 13, color: "var(--k-text)" }}>
            {site.asset ? (
              <>
                <div>{site.asset.name}</div>
                <div style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 4 }}>
                  {site.asset.kind}
                  {site.asset.provider ? ` · ${site.asset.provider}` : ""}
                </div>
              </>
            ) : (
              <span style={{ color: "var(--k-faint)" }}>no asset assigned</span>
            )}
          </div>
        </Panel>

        <Panel
          icon={Activity}
          title="Status"
          right={
            <span className="font-mono capitalize" style={{ fontSize: 11, color: statusTone(site.status) }}>
              {site.status}
            </span>
          }
        >
          <div className="px-5 py-4 font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            created {relativeTime(site.createdAt)}
          </div>
        </Panel>
      </div>

      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))" }}>
        <Panel icon={Activity} title="Recent events">
          {events.length === 0 ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
              No events yet.
            </div>
          ) : (
            events.map((e, i) => (
              <div
                key={e.id}
                className="flex items-center gap-3 px-5 py-2.5 font-mono"
                style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", fontSize: 12 }}
              >
                <span style={{ color: "var(--k-sub)", flex: 1 }}>{e.type}</span>
                <span style={{ color: "var(--k-faint)" }}>{e.source}</span>
                <span style={{ color: "var(--k-faint)" }}>{relativeTime(e.createdAt)}</span>
              </div>
            ))
          )}
        </Panel>

        <Panel icon={Eye} title="Open insights">
          <div className="space-y-3 p-3">
            {insights.length === 0 ? (
              <div className="py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
                No open insights.
              </div>
            ) : (
              insights.map((i) => (
                <InsightCard
                  key={i.id}
                  insight={i}
                  action={
                    <>
                      {i.status === "open" ? (
                        <form action={acknowledgeInsightAction}>
                          <input type="hidden" name="id" value={i.id} />
                          <FormButton variant="ghost">acknowledge</FormButton>
                        </form>
                      ) : null}
                      <form action={resolveInsightAction}>
                        <input type="hidden" name="id" value={i.id} />
                        <FormButton variant="ghost">resolve</FormButton>
                      </form>
                    </>
                  }
                />
              ))
            )}
          </div>
        </Panel>
      </div>
    </>
  );
}
