import { notFound } from "next/navigation";
import { Users, Globe, Contact as ContactIcon, Activity, Eye, Plus, Image as ImageIcon } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { recentEventsForEntity } from "@/lib/events";
import { insightsForEntity } from "@/lib/insights";
import { relativeTime } from "@/lib/utils";
import { Panel } from "@/components/instrument/instrument";
import { InsightCard } from "@/components/argus/insight-card";
import { NavLink } from "@/components/loader/nav-link";
import { NewSiteForm } from "@/components/websites/new-site-form";
import { DeleteSiteButton } from "@/components/websites/delete-site-button";
import { WebsiteVerifyChip } from "@/components/cyber/website-verify-chip";
import { acknowledgeInsightAction, resolveInsightAction } from "@/app/(dashboard)/argus/actions";
import {
  LabeledInput,
  LabeledTextarea,
  LabeledSelect,
  FormButton,
  statusTone,
} from "@/components/instrument/forms";
import {
  updateClientAction,
  archiveClientAction,
  addContactAction,
  deleteContactAction,
  uploadClientLogoAction,
  removeClientLogoAction,
} from "../actions";

export default async function ClientDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const t = await requireOperator();
  const { id } = await params;

  const client = await prisma.client.findFirst({
    where: { id, orgId: t.orgId },
    include: {
      contacts: { orderBy: { createdAt: "asc" } },
      sites: { include: { domain: true }, orderBy: { createdAt: "desc" } },
    },
  });
  if (!client) notFound();

  const [events, insights, assets] = await Promise.all([
    recentEventsForEntity(t.orgId, "client", client.id, 10),
    insightsForEntity(t.orgId, "client", client.id),
    prisma.asset.findMany({ where: { orgId: t.orgId }, orderBy: { name: "asc" } }),
  ]);

  return (
    <>
      <Panel
        icon={Users}
        title={client.name}
        right={
          <span className="font-mono capitalize" style={{ fontSize: 11, color: statusTone(client.status) }}>
            {client.status}
          </span>
        }
      >
        <form action={updateClientAction} className="grid gap-3 p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
          <input type="hidden" name="id" value={client.id} />
          <LabeledInput label="Name" name="name" defaultValue={client.name} required />
          <LabeledSelect
            label="Status"
            name="status"
            defaultValue={client.status}
            options={[
              { value: "active", label: "active" },
              { value: "prospect", label: "prospect" },
              { value: "paused", label: "paused" },
              { value: "archived", label: "archived" },
            ]}
          />
          <div style={{ gridColumn: "1 / -1" }}>
            <LabeledTextarea label="Notes" name="notes" defaultValue={client.notes ?? ""} />
          </div>
          {/* Commerce flag: drives the PCI DSS readiness lens (in scope only for a client
              that takes card payments). */}
          <label className="font-mono" style={{ gridColumn: "1 / -1", display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--k-sub)" }}>
            <input type="checkbox" name="commerce" defaultChecked={client.commerce} style={{ accentColor: "var(--k-blue)" }} />
            commerce client (takes card payments) - enables the PCI DSS readiness lens
          </label>
          <label className="font-mono" style={{ gridColumn: "1 / -1", display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12, color: "var(--k-sub)" }}>
            <input type="checkbox" name="euMarket" defaultChecked={client.euMarket} style={{ accentColor: "var(--k-blue)" }} />
            places a digital product on the EU market - enables the CRA readiness assessment
          </label>
          <div className="flex items-center gap-2" style={{ gridColumn: "1 / -1" }}>
            <FormButton>Save changes</FormButton>
          </div>
        </form>
        <div className="px-4 pb-4">
          <form action={archiveClientAction}>
            <input type="hidden" name="id" value={client.id} />
            <FormButton variant="danger">Archive client</FormButton>
          </form>
        </div>
      </Panel>

      {t.role === "owner" ? (
        <Panel
          icon={ImageIcon}
          title="Brand logo"
          right={
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              white-label
            </span>
          }
        >
          <div className="flex flex-wrap items-center gap-4 p-4">
            <span
              className="flex items-center justify-center"
              style={{ width: 48, height: 48, border: "1px solid var(--k-line)", background: "var(--k-panel-hi)" }}
            >
              {client.logo ? (
                // eslint-disable-next-line @next/next/no-img-element
                <img src={client.logo} alt={`${client.name} logo`} style={{ maxWidth: 44, maxHeight: 44, objectFit: "contain" }} />
              ) : (
                <ImageIcon size={18} color="var(--k-faint)" />
              )}
            </span>
            <div style={{ flex: 1, minWidth: 220 }}>
              <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }}>
                {client.logo
                  ? "This client's profile shows this logo as the brand mark."
                  : "No logo set. This client's profile uses the Korrith mark."}
              </div>
              <form action={uploadClientLogoAction} className="mt-2 flex flex-wrap items-center gap-2">
                <input type="hidden" name="id" value={client.id} />
                <input
                  type="file"
                  name="logo"
                  accept="image/png,image/jpeg,image/webp,image/svg+xml"
                  required
                  className="font-mono"
                  style={{ fontSize: 12, color: "var(--k-sub)" }}
                />
                <FormButton>Upload logo</FormButton>
              </form>
              <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4 }}>
                png, jpeg, webp or svg, up to 256 kb.
              </div>
            </div>
            {client.logo ? (
              <form action={removeClientLogoAction}>
                <input type="hidden" name="id" value={client.id} />
                <FormButton variant="ghost">Remove logo</FormButton>
              </form>
            ) : null}
          </div>
        </Panel>
      ) : null}

      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))" }}>
        <Panel
          icon={Globe}
          title="Sites"
          right={
            <NavLink href="/websites" className="font-mono" style={{ fontSize: 11, color: "var(--k-blue)" }}>
              all sites
            </NavLink>
          }
        >
          {client.sites.length === 0 ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
              No sites yet. Add the first one below.
            </div>
          ) : (
            client.sites.map((s, i) => (
              <div
                key={s.id}
                className="flex flex-wrap items-center gap-3 px-5 py-2.5"
                style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}
              >
                <NavLink href={`/websites/${s.id}`} className="flex items-center gap-3" style={{ flex: "1 1 220px", minWidth: 0 }}>
                  <span style={{ width: 6, height: 6, borderRadius: 9, background: statusTone(s.status) }} />
                  <span style={{ fontSize: 13, flex: 1, color: "var(--k-text)" }}>{s.name}</span>
                  <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
                    {s.domain?.name ?? "no domain"}
                  </span>
                </NavLink>
                {/* Per-website verification: status chip + its own scoped Verify button. */}
                <WebsiteVerifyChip domain={s.domain} />
                <DeleteSiteButton siteId={s.id} siteName={s.name} />
              </div>
            ))
          )}
          {/* Scoped create: a site added here belongs to this client only. Same
              shared form, in-flight feedback and duplicate guard as /websites. */}
          <div style={{ borderTop: "1px solid var(--k-line)" }}>
            <NewSiteForm clients={[{ id: client.id, name: client.name }]} assets={assets.map((a) => ({ id: a.id, name: a.name }))} lockClientId={client.id} />
          </div>
        </Panel>

        <Panel icon={ContactIcon} title="Contacts">
          {client.contacts.map((c, i) => (
            <div
              key={c.id}
              className="flex items-center gap-3 px-5 py-2.5"
              style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}
            >
              <div className="min-w-0 flex-1">
                <div style={{ fontSize: 13, color: "var(--k-text)" }}>
                  {c.name}
                  {c.role ? <span className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}> · {c.role}</span> : null}
                </div>
                <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
                  {c.email ?? ""} {c.phone ? `· ${c.phone}` : ""}
                </div>
              </div>
              <form action={deleteContactAction}>
                <input type="hidden" name="id" value={c.id} />
                <FormButton variant="ghost">remove</FormButton>
              </form>
            </div>
          ))}
          <form
            action={addContactAction}
            className="grid gap-2 p-4"
            style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", borderTop: "1px solid var(--k-line)" }}
          >
            <input type="hidden" name="clientId" value={client.id} />
            <LabeledInput label="Name" name="name" required />
            <LabeledInput label="Email" name="email" type="email" />
            <LabeledInput label="Role" name="role" />
            <div style={{ gridColumn: "1 / -1" }}>
              <FormButton variant="ghost">
                <span className="inline-flex items-center gap-1">
                  <Plus size={12} /> add contact
                </span>
              </FormButton>
            </div>
          </form>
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
