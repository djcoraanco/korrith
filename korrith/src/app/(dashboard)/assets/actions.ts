"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";

import { requireOperator } from "@/lib/tenant";
import { recordAudit } from "@/lib/audit";
import { registerAsset, markAsset, declareAssetRelationship } from "@/lib/asset-record";
import { ASSET_TYPE_VALUES } from "@/app/(dashboard)/assets/asset-types";

/*
 * Assets page actions. Thin wrappers around the testable asset-record functions: they resolve the tenant
 * (operator-only writes), call registerAsset / markAsset, audit, and revalidate. registerAsset WRITES only
 * the AssetRecord; markAsset writes the AssetRecord and, for a website asset linked to a Site, syncs that
 * one Site (the only transitional coupling this phase allows). No existing reader is switched, no score
 * moves. The asset types come from the shared asset-types module (the FULL AssetType set).
 */

const registerSchema = z.object({
  clientId: z.string().min(1),
  type: z.enum(ASSET_TYPE_VALUES),
  name: z.string().min(1).max(200),
  identifier: z.string().max(300).optional(),
});

export type RegisterState = { ok: boolean; message: string; asset?: { id: string; name: string; ownershipVerified: boolean } } | null;

export async function registerAssetAction(_prev: RegisterState, formData: FormData): Promise<RegisterState> {
  try {
    const t = await requireOperator();
    if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can register an asset." };
    const parsed = registerSchema.safeParse({
      clientId: formData.get("clientId"),
      type: formData.get("type"),
      name: formData.get("name"),
      identifier: formData.get("identifier") || undefined,
    });
    if (!parsed.success) return { ok: false, message: "Check the form: a client, a type and a name are required." };

    const res = await registerAsset(t.orgId, parsed.data);
    if (!res.ok) return { ok: false, message: res.message };

    await recordAudit({
      orgId: t.orgId,
      actorType: "user",
      actorId: t.userId,
      action: "asset.registered",
      entityType: "asset-record",
      entityId: res.asset.id,
      after: { name: res.asset.name, type: res.asset.type, clientId: res.asset.clientId, ownershipVerified: res.asset.ownershipVerified },
    });

    revalidatePath("/assets");
    const ownership = res.asset.ownershipVerified ? "ownership auto-verified from a scannable domain" : "ownership operator-asserted (not auto-verified)";
    return { ok: true, message: `Registered ${res.asset.name} (${ownership}).`, asset: { id: res.asset.id, name: res.asset.name, ownershipVerified: res.asset.ownershipVerified } };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Could not register the asset." };
  }
}

const markSchema = z.object({
  assetId: z.string().min(1),
  crownJewel: z.boolean(),
  dataSensitivityYears: z.number().int().positive().max(200).nullable(),
});

export type MarkState = { ok: boolean; message: string } | null;

export async function markAssetAction(_prev: MarkState, formData: FormData): Promise<MarkState> {
  try {
    const t = await requireOperator();
    if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can mark an asset." };
    const rawYears = String(formData.get("dataSensitivityYears") ?? "").trim();
    const years = rawYears === "" ? null : Number(rawYears);
    const parsed = markSchema.safeParse({
      assetId: formData.get("assetId"),
      crownJewel: formData.get("crownJewel") === "on" || formData.get("crownJewel") === "true",
      dataSensitivityYears: years != null && Number.isFinite(years) && years > 0 ? Math.floor(years) : null,
    });
    if (!parsed.success) return { ok: false, message: "Check the crown-jewel and data-sensitivity inputs." };

    const res = await markAsset(t.orgId, parsed.data.assetId, { crownJewel: parsed.data.crownJewel, dataSensitivityYears: parsed.data.dataSensitivityYears });
    if (!res.ok) return { ok: false, message: res.message };

    await recordAudit({
      orgId: t.orgId,
      actorType: "user",
      actorId: t.userId,
      action: "asset.marked",
      entityType: "asset-record",
      entityId: parsed.data.assetId,
      after: { crownJewel: res.asset.crownJewel, dataSensitivityYears: res.asset.dataSensitivityYears, feedsExposureDirectly: res.synced },
    });

    revalidatePath("/assets");
    // A website asset is read DIRECTLY by the Site-reading capabilities (HNDL, blast radius) -- the mark
    // writes only the AssetRecord, which is now the source of truth -- so revalidate those views at once;
    // a non-website asset is recorded honestly on the AssetRecord and composes into them along a grounded edge.
    if (res.synced) {
      revalidatePath("/quantum");
      revalidatePath("/cybersecurity");
      revalidatePath("/dashboard");
    }
    const detail = res.asset.crownJewel
      ? res.synced
        ? "crown jewel; the exposure timelines read the asset directly now"
        : "crown jewel; recorded on the asset (composes into the exposure graph along a grounded edge)"
      : "not a crown jewel";
    return { ok: true, message: `Updated ${res.asset.name}: ${detail}.` };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Could not update the asset." };
  }
}

const declareSchema = z.object({
  fromAssetId: z.string().min(1),
  targetKind: z.enum(["asset", "site"]),
  targetId: z.string().min(1),
  relation: z.string().min(1).max(120),
});

export type DeclareState = { ok: boolean; message: string } | null;

export async function declareRelationshipAction(_prev: DeclareState, formData: FormData): Promise<DeclareState> {
  try {
    const t = await requireOperator();
    if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can declare a relationship." };
    const parsed = declareSchema.safeParse({
      fromAssetId: formData.get("fromAssetId"),
      targetKind: formData.get("targetKind"),
      targetId: formData.get("targetId"),
      relation: formData.get("relation"),
    });
    if (!parsed.success) return { ok: false, message: "Check the form: a source asset, a target and a relationship label are required." };
    const d = parsed.data;

    const res = await declareAssetRelationship(t.orgId, {
      fromAssetId: d.fromAssetId,
      toAssetId: d.targetKind === "asset" ? d.targetId : null,
      toSiteId: d.targetKind === "site" ? d.targetId : null,
      relation: d.relation,
    });
    if (!res.ok) return { ok: false, message: res.message };

    await recordAudit({
      orgId: t.orgId,
      actorType: "user",
      actorId: t.userId,
      action: "asset.relationship.declared",
      entityType: "asset-edge",
      entityId: res.edge.id,
      after: { fromAssetId: res.edge.fromAssetId, toAssetId: res.edge.toAssetId, toSiteId: res.edge.toSiteId, relation: res.edge.relation, source: res.edge.source },
    });

    revalidatePath("/assets");
    // Operator-declared and candidate-until-verified; existing graph reasoning composes it in a later step.
    return { ok: true, message: `Declared "${res.edge.relation}" (operator-declared, candidate). It is structure only until a later step composes it into the exposure graph.` };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Could not declare the relationship." };
  }
}
