"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { recordEvent } from "@/lib/events";
import { analyzeEntity } from "@/lib/argus";
import { supersedeOpenInsights } from "@/lib/insights";
import { scanSitePosture } from "@/lib/agents/site-posture";
import { classifyNewDomain, generateToken } from "@/lib/domain-verify";

/*
 * Websites (Sites) module mutations. Org scoped, audited, and emit events. A
 * Site belongs to a Client, may live on an Asset, and may carry one Domain.
 */

const baseSiteFields = {
  name: z.string().min(1).max(200),
  label: z.string().max(120).optional(),
  clientId: z.string().min(1),
  url: z.string().max(300).optional(),
  status: z.enum(["active", "staging", "offline", "archived"]),
  assetId: z.string().optional(),
};

// Create requires a domain or full URL so the site has a real scan target.
const createSiteSchema = z.object({ ...baseSiteFields, target: z.string().min(1).max(300) });

// Edit keeps the domain optional (it may already be set).
const updateSiteSchema = z.object({ ...baseSiteFields, domainName: z.string().max(253).optional() });

// Normalize a domain or URL into a bare host (the scan target), or null when it
// does not look like a real domain.
function hostFrom(input: string): string | null {
  let s = input.trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""); // strip scheme
  s = s.split("/")[0].split("?")[0].split("#")[0]; // strip path/query/fragment
  s = s.replace(/:\d+$/, ""); // strip port
  if (!/^([a-z0-9\-]+\.)+[a-z]{2,}$/.test(s)) return null;
  return s;
}

// The result the create form renders: an honest loading -> success | error |
// duplicate state, driven by the real request and the real site record. On
// success it names the created site and links to it; on a duplicate domain it
// blocks instead of writing a second site.
export type CreateSiteState = { ok: boolean; message: string; site?: { id: string; name: string; host: string } } | null;

export async function createSiteAction(_prev: CreateSiteState, formData: FormData): Promise<CreateSiteState> {
  try {
    const t = await requireOperator();
    const parsed = createSiteSchema.safeParse({
      name: formData.get("name"),
      label: formData.get("label") || undefined,
      clientId: formData.get("clientId"),
      url: formData.get("url") || undefined,
      status: formData.get("status") || "active",
      assetId: formData.get("assetId") || undefined,
      target: formData.get("target"),
    });
    if (!parsed.success) return { ok: false, message: "Check the form: a name, client and a valid domain are required." };
    const data = parsed.data;

    // The target field accepts a domain or a full URL; derive the host from it, or
    // from the optional URL field as a fallback. A site is only registered with a
    // real, scannable host.
    const host = hostFrom(data.target) ?? hostFrom(data.url ?? "");
    if (!host) return { ok: false, message: "Enter a valid domain or URL, for example example.com." };

    const client = await prisma.client.findFirst({ where: { id: data.clientId, orgId: t.orgId } });
    if (!client) return { ok: false, message: "That client was not found." };

    // Duplicate-domain guard. A domain is unique across the whole system and binds
    // to one client: the same domain on this client is a duplicate, and a domain
    // already claimed by another client cannot be re-registered here.
    const existing = await prisma.domain.findFirst({
      where: { name: host },
      select: { id: true, orgId: true, site: { select: { clientId: true } } },
    });
    if (existing) {
      if (existing.orgId === t.orgId && existing.site.clientId === client.id) {
        return { ok: false, message: `${host} already exists for ${client.name}.` };
      }
      return { ok: false, message: `${host} is already registered to another client and cannot be added again.` };
    }

    const assetId =
      data.assetId && (await prisma.asset.findFirst({ where: { id: data.assetId, orgId: t.orgId } }))
        ? data.assetId
        : null;

    // Keep an explicit URL if one was given, otherwise derive one from the host.
    const url = data.url && /^[a-z]+:\/\//i.test(data.url) ? data.url : `https://${host}`;

    const site = await prisma.site.create({
      data: { orgId: t.orgId, clientId: client.id, name: data.name, label: data.label || null, url, status: data.status, assetId },
    });
    // A new domain enters the authorization gate. It is not scannable until its
    // ownership is verified, except a subdomain already covered by a verified root
    // (Layer 1 enumeration), which is auto-verified on add. An additional root for
    // a client that already has one enters the operator approval queue.
    const cls = await classifyNewDomain(t.orgId, client.id, host);
    const auto = cls.autoVerifiedFromRoot;
    await prisma.domain.create({
      data: {
        orgId: t.orgId,
        siteId: site.id,
        name: host,
        verificationToken: generateToken(),
        isRoot: cls.isRoot,
        verificationKind: cls.verificationKind,
        rootApproval: cls.rootApproval,
        ...(auto
          ? {
              verificationStatus: "verified",
              verificationMethod: "dns-txt",
              verifiedAt: new Date(),
              verificationEvidence: { method: "subdomain-auto", coveredByRoot: auto.name, note: "covered by a verified root via Layer 1 enumeration", timestamp: new Date().toISOString() },
            }
          : { verificationStatus: "pending" }),
      },
    });

    // The client now has a site, so any "has no sites yet" onboarding insight is
    // stale: supersede it instead of letting it contradict the new posture.
    await supersedeOpenInsights(
      t.orgId,
      { sourceAgent: "argus-core", entityType: "client", entityId: client.id, titleContains: "no sites" },
      "client now has a registered site"
    );

    await recordAudit({
      orgId: t.orgId,
      actorType: "user",
      actorId: t.userId,
      action: "site.created",
      entityType: "site",
      entityId: site.id,
      after: { name: site.name, clientId: client.id, domain: host },
    });
    await recordEvent({ orgId: t.orgId, source: "websites", type: "site.created", entityType: "site", entityId: site.id, payload: { name: site.name } });

    // Only a verified domain is scannable. A subdomain auto-covered by a verified
    // root can be scanned and assessed immediately; a pending or additional-root
    // domain is not scanned until its ownership is verified, so we do not kick the
    // posture scan or the reasoning pass for it (there is nothing to assess yet).
    // The background work is fire-and-forget so the confirmation stays immediate.
    if (auto) {
      void Promise.allSettled([analyzeEntity(t.orgId, "site", site.id, { authorId: t.userId }), scanSitePosture(t.orgId, site.id)]);
    }

    revalidatePath("/websites");
    revalidatePath(`/clients/${client.id}`);
    revalidatePath("/cybersecurity");
    revalidatePath("/dashboard");
    revalidatePath("/argus");
    return { ok: true, message: `Created ${site.name}.`, site: { id: site.id, name: site.name, host } };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Could not create the site." };
  }
}

// Delete a site, scoped to the caller's org. Destructive and cascading: the
// site's Domain cascades by schema, and its polymorphic findings (insights and
// their approvals) and scan events are removed by hand, so the score, findings
// index, reports and decks return to honest values. Returns an honest state.
export type DeleteSiteState = { ok: boolean; message: string } | null;

export async function deleteSiteAction(_prev: DeleteSiteState, formData: FormData): Promise<DeleteSiteState> {
  try {
    const t = await requireOperator();
    const id = String(formData.get("id") ?? "");
    const site = await prisma.site.findFirst({ where: { id, orgId: t.orgId }, include: { domain: true } });
    if (!site) return { ok: false, message: "site not found" };

    const insights = await prisma.insight.findMany({ where: { orgId: t.orgId, entityType: "site", entityId: site.id }, select: { id: true } });
    const insightIds = insights.map((i) => i.id);
    if (insightIds.length) await prisma.initiative.deleteMany({ where: { orgId: t.orgId, insightId: { in: insightIds } } });
    await prisma.insight.deleteMany({ where: { orgId: t.orgId, entityType: "site", entityId: site.id } });
    await prisma.event.deleteMany({ where: { orgId: t.orgId, entityType: "site", entityId: site.id } });

    const host = site.domain?.name ?? null;
    await prisma.site.delete({ where: { id: site.id } }); // cascades the Domain

    await recordAudit({
      orgId: t.orgId,
      actorType: "user",
      actorId: t.userId,
      action: "site.deleted",
      entityType: "site",
      entityId: site.id,
      before: { name: site.name, clientId: site.clientId, domain: host },
    });
    // Record the event against the client (the site no longer exists) so it stays
    // a real, attributable record in the client's activity.
    await recordEvent({ orgId: t.orgId, source: "websites", type: "site.deleted", severity: "low", entityType: "client", entityId: site.clientId, payload: { name: site.name, domain: host } });

    revalidatePath("/websites");
    revalidatePath(`/clients/${site.clientId}`);
    revalidatePath("/cybersecurity");
    revalidatePath("/dashboard");
    revalidatePath("/argus");
    return { ok: true, message: `Deleted ${site.name}.` };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Could not delete the site." };
  }
}

export async function updateSiteAction(formData: FormData) {
  const t = await requireOperator();
  const id = String(formData.get("id"));
  const before = await prisma.site.findFirst({ where: { id, orgId: t.orgId }, include: { domain: true } });
  if (!before) return;

  const data = updateSiteSchema.parse({
    name: formData.get("name"),
    label: formData.get("label") || undefined,
    clientId: before.clientId,
    url: formData.get("url") || undefined,
    status: formData.get("status"),
    assetId: formData.get("assetId") || undefined,
    domainName: formData.get("domainName") || undefined,
  });

  const assetId =
    data.assetId && (await prisma.asset.findFirst({ where: { id: data.assetId, orgId: t.orgId } }))
      ? data.assetId
      : null;

  const after = await prisma.site.update({
    where: { id: before.id },
    data: { name: data.name, label: data.label || null, url: data.url || null, status: data.status, assetId },
  });

  // Upsert the domain when provided.
  if (data.domainName) {
    const name = data.domainName.trim().toLowerCase();
    if (before.domain) {
      await prisma.domain.update({ where: { id: before.domain.id }, data: { name } });
    } else {
      await prisma.domain.create({ data: { orgId: t.orgId, siteId: before.id, name } });
    }
  }

  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "site.updated",
    entityType: "site",
    entityId: id,
    before: { name: before.name, status: before.status, url: before.url, domain: before.domain?.name ?? null },
    after: { name: after.name, status: after.status, url: after.url, domain: data.domainName ?? before.domain?.name ?? null },
  });
  revalidatePath(`/websites/${id}`);
  revalidatePath("/websites");
}

export async function archiveSiteAction(formData: FormData) {
  const t = await requireOperator();
  const id = String(formData.get("id"));
  const before = await prisma.site.findFirst({ where: { id, orgId: t.orgId } });
  if (!before) return;
  await prisma.site.update({ where: { id: before.id }, data: { status: "archived" } });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "site.archived",
    entityType: "site",
    entityId: id,
    before: { status: before.status },
    after: { status: "archived" },
  });
  await recordEvent({
    orgId: t.orgId,
    source: "websites",
    type: "site.archived",
    severity: "low",
    entityType: "site",
    entityId: id,
  });
  revalidatePath(`/websites/${id}`);
  revalidatePath("/websites");
}
