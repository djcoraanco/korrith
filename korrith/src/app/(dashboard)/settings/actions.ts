"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";

/*
 * Settings actions. Client settings are per-client and isolated: the action only ever
 * writes the ACTIVE client (resolved from the profile scope, validated against the org),
 * so one client's settings can never affect another. Every change is audited. There are no
 * operator-only settings here; those are estate-scope readouts on the page.
 */

export type SettingsState = { ok: boolean; message: string } | null;

export async function updateClientSettingsAction(_prev: SettingsState, formData: FormData): Promise<SettingsState> {
  const t = await requireTenant();
  const scope = await getActiveScope(t);
  // Per-client isolation: only the active client's settings are writable here.
  if (scope.kind !== "client") return { ok: false, message: "Switch to a client profile to edit its settings." };
  const client = await prisma.client.findFirst({ where: { id: scope.clientId, orgId: t.orgId }, select: { id: true, commerce: true, euMarket: true, criticality: true, credentialTestAuthorized: true, alertContact: true, assetValueUsd: true, annualRevenueUsd: true, sensitiveRecordCount: true } });
  if (!client) return { ok: false, message: "That client was not found." };

  const criticalityRaw = String(formData.get("criticality") ?? "standard");
  const criticality = ["standard", "elevated", "critical"].includes(criticalityRaw) ? criticalityRaw : "standard";
  // Operator-provided business-impact inputs for the bounded financial-exposure overlay. A blank field
  // means "not supplied" (null), so the overlay reads honest-unavailable rather than a fabricated number.
  // Negative or non-numeric input is treated as not-supplied. These move no posture score.
  const intInput = (key: string): number | null => {
    const raw = String(formData.get(key) ?? "").replace(/[$,\s]/g, "").trim();
    if (!raw) return null;
    const n = Math.floor(Number(raw));
    return Number.isFinite(n) && n >= 0 ? n : null;
  };
  const before = { commerce: client.commerce, euMarket: client.euMarket, criticality: client.criticality, credentialTestAuthorized: client.credentialTestAuthorized, alertContact: client.alertContact, assetValueUsd: client.assetValueUsd, annualRevenueUsd: client.annualRevenueUsd, sensitiveRecordCount: client.sensitiveRecordCount };
  const after = {
    commerce: formData.get("commerce") === "on",
    euMarket: formData.get("euMarket") === "on",
    criticality,
    credentialTestAuthorized: formData.get("credentialTestAuthorized") === "on",
    alertContact: (String(formData.get("alertContact") ?? "").trim() || null),
    assetValueUsd: intInput("assetValueUsd"),
    annualRevenueUsd: intInput("annualRevenueUsd"),
    sensitiveRecordCount: intInput("sensitiveRecordCount"),
  };
  await prisma.client.update({ where: { id: client.id }, data: after });
  await recordAudit({ orgId: t.orgId, actorType: "user", actorId: t.userId, action: "client.settings.updated", entityType: "client", entityId: client.id, before, after });

  revalidatePath("/settings");
  revalidatePath("/cybersecurity");
  return { ok: true, message: "Client settings saved." };
}
