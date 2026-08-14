"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";

import { requireTenant } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { recordEvent } from "@/lib/events";

/*
 * Clients module mutations. Every write is org scoped, records an audit entry
 * with the before and after, and emits an event into the unified layer.
 */

const clientSchema = z.object({
  name: z.string().min(1).max(200),
  status: z.enum(["active", "prospect", "paused", "archived"]),
  notes: z.string().max(2000).optional(),
});

// The result the create form renders: an honest loading -> success | error state,
// mirroring the create-site form. On success it names the created client and
// links to it; the form clears and the submit is guarded against a double click.
export type CreateClientState = { ok: boolean; message: string; client?: { id: string; name: string } } | null;

export async function createClientAction(_prev: CreateClientState, formData: FormData): Promise<CreateClientState> {
  try {
  const t = await requireTenant();
  const parsed = clientSchema.safeParse({
    name: formData.get("name"),
    status: formData.get("status") || "active",
    notes: formData.get("notes") || undefined,
  });
  if (!parsed.success) return { ok: false, message: "Enter a client name." };
  const data = parsed.data;

  const client = await prisma.client.create({ data: { orgId: t.orgId, ...data } });

  // Optional brand logo at creation (the existing white-label field).
  const logo = await fileToLogoDataUrl(formData.get("logo"));
  if (logo) await prisma.client.update({ where: { id: client.id }, data: { logo } });

  // Optional primary contact at creation.
  const contactName = String(formData.get("contactName") ?? "").trim();
  const contactEmail = String(formData.get("contactEmail") ?? "").trim();
  if (contactName) {
    await prisma.contact.create({
      data: {
        orgId: t.orgId,
        clientId: client.id,
        name: contactName.slice(0, 200),
        email: contactEmail ? contactEmail.slice(0, 200) : null,
      },
    });
  }

  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "client.created",
    entityType: "client",
    entityId: client.id,
    after: { name: client.name, status: client.status },
  });
  await recordEvent({
    orgId: t.orgId,
    source: "clients",
    type: "client.created",
    entityType: "client",
    entityId: client.id,
    payload: { name: client.name },
  });
  // The proactive Argus reasoning pass is not run inline: a brand-new client has
  // no sites to assess yet, and the onboarding insight is raised on the next
  // dashboard view or sweep, so the success confirmation stays immediate (the
  // same reason create-site does not scan an unverified domain on add).

  revalidatePath("/clients");
  revalidatePath("/dashboard");
  return { ok: true, message: `Created ${client.name}.`, client: { id: client.id, name: client.name } };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Could not create the client." };
  }
}

export async function updateClientAction(formData: FormData) {
  const t = await requireTenant();
  const id = String(formData.get("id"));
  const before = await prisma.client.findFirst({ where: { id, orgId: t.orgId } });
  if (!before) return;
  const data = clientSchema.parse({
    name: formData.get("name"),
    status: formData.get("status"),
    notes: formData.get("notes") || undefined,
  });
  const after = await prisma.client.update({ where: { id: before.id }, data });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "client.updated",
    entityType: "client",
    entityId: id,
    before: { name: before.name, status: before.status, notes: before.notes },
    after: { name: after.name, status: after.status, notes: after.notes },
  });
  revalidatePath(`/clients/${id}`);
  revalidatePath("/clients");
}

export async function archiveClientAction(formData: FormData) {
  const t = await requireTenant();
  const id = String(formData.get("id"));
  const before = await prisma.client.findFirst({ where: { id, orgId: t.orgId } });
  if (!before) return;
  await prisma.client.update({ where: { id: before.id }, data: { status: "archived" } });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "client.archived",
    entityType: "client",
    entityId: id,
    before: { status: before.status },
    after: { status: "archived" },
  });
  await recordEvent({
    orgId: t.orgId,
    source: "clients",
    type: "client.archived",
    severity: "low",
    entityType: "client",
    entityId: id,
  });
  revalidatePath(`/clients/${id}`);
  revalidatePath("/clients");
}

// Owner-facing brand logo upload for white-label. The image is validated and
// stored as a data url on the client, so the shell can render it as the brand
// mark with no external file storage. Kept small to bound the row size.
const LOGO_MAX_BYTES = 256 * 1024;
const LOGO_TYPES = ["image/png", "image/jpeg", "image/webp", "image/svg+xml"];

// Validate an uploaded image and return it as a data url, or null when there is
// no usable file. Shared by client creation and the logo upload control.
async function fileToLogoDataUrl(file: unknown): Promise<string | null> {
  if (!(file instanceof File) || file.size === 0) return null;
  if (!LOGO_TYPES.includes(file.type) || file.size > LOGO_MAX_BYTES) return null;
  const buf = Buffer.from(await file.arrayBuffer());
  return `data:${file.type};base64,${buf.toString("base64")}`;
}

export async function uploadClientLogoAction(formData: FormData) {
  const t = await requireTenant();
  if (t.role !== "owner") return;
  const id = String(formData.get("id"));
  const dataUrl = await fileToLogoDataUrl(formData.get("logo"));
  if (!dataUrl) return;

  const client = await prisma.client.findFirst({ where: { id, orgId: t.orgId } });
  if (!client) return;

  await prisma.client.update({ where: { id: client.id }, data: { logo: dataUrl } });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "client.logo.updated",
    entityType: "client",
    entityId: id,
    after: { logo: "updated" },
  });
  revalidatePath(`/clients/${id}`);
  revalidatePath("/", "layout");
}

export async function removeClientLogoAction(formData: FormData) {
  const t = await requireTenant();
  if (t.role !== "owner") return;
  const id = String(formData.get("id"));
  const client = await prisma.client.findFirst({ where: { id, orgId: t.orgId } });
  if (!client || !client.logo) return;
  await prisma.client.update({ where: { id: client.id }, data: { logo: null } });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "client.logo.removed",
    entityType: "client",
    entityId: id,
    before: { logo: "set" },
  });
  revalidatePath(`/clients/${id}`);
  revalidatePath("/", "layout");
}

const contactSchema = z.object({
  clientId: z.string().min(1),
  name: z.string().min(1).max(200),
  email: z.string().email().optional().or(z.literal("")),
  phone: z.string().max(60).optional(),
  role: z.string().max(60).optional(),
});

export async function addContactAction(formData: FormData) {
  const t = await requireTenant();
  const parsed = contactSchema.parse({
    clientId: formData.get("clientId"),
    name: formData.get("name"),
    email: formData.get("email") || undefined,
    phone: formData.get("phone") || undefined,
    role: formData.get("role") || undefined,
  });
  const client = await prisma.client.findFirst({ where: { id: parsed.clientId, orgId: t.orgId } });
  if (!client) return;
  const contact = await prisma.contact.create({
    data: {
      orgId: t.orgId,
      clientId: client.id,
      name: parsed.name,
      email: parsed.email || null,
      phone: parsed.phone || null,
      role: parsed.role || null,
    },
  });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "contact.created",
    entityType: "contact",
    entityId: contact.id,
    after: { name: contact.name, clientId: client.id },
  });
  revalidatePath(`/clients/${client.id}`);
}

export async function deleteContactAction(formData: FormData) {
  const t = await requireTenant();
  const id = String(formData.get("id"));
  const before = await prisma.contact.findFirst({ where: { id, orgId: t.orgId } });
  if (!before) return;
  await prisma.contact.delete({ where: { id: before.id } });
  await recordAudit({
    orgId: t.orgId,
    actorType: "user",
    actorId: t.userId,
    action: "contact.deleted",
    entityType: "contact",
    entityId: id,
    before: { name: before.name },
  });
  revalidatePath(`/clients/${before.clientId}`);
}
