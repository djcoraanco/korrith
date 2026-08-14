import { prisma } from "@/lib/prisma";
import { isDomainScannable } from "@/lib/domain-verify";
import type { ActiveScope } from "@/lib/profile";
import type { AssetType } from "@prisma/client";

/*
 * Site -> AssetRecord backfill (PURELY ADDITIVE foundation). For every existing Site it creates exactly
 * one `website` AssetRecord, linked by sourceSiteId, owned by the same Client the Site is owned by (the
 * estate owns its own sites exactly as Site ownership works today: Site.clientId is mirrored), with
 * crownJewel, dataSensitivityYears and the ownership-verified state copied so the record mirrors the Site.
 *
 * ownershipVerified is the SAME candidate-until-verified gate Site uses (isDomainScannable of the site's
 * domain), so a site reads exactly what its scanning gate reads. identifier is the site's domain name,
 * honest-null where the site has no domain.
 *
 * Idempotent: keyed on the Site link (unique sourceSiteId), so a re-run creates no duplicates and never
 * overwrites an existing record. It READS Site (unchanged), WRITES only AssetRecord, switches no reader,
 * touches no capability, and moves no score.
 */
export async function backfillAssetRecords(orgId: string): Promise<{ created: number; existing: number }> {
  const sites = await prisma.site.findMany({ where: { orgId }, include: { domain: true } });
  let created = 0;
  let existing = 0;
  for (const s of sites) {
    const present = await prisma.assetRecord.findUnique({ where: { sourceSiteId: s.id }, select: { id: true } });
    if (present) { existing++; continue; }
    const ownershipVerified = s.domain ? isDomainScannable(s.domain) : false;
    await prisma.assetRecord.create({
      data: {
        orgId: s.orgId,
        clientId: s.clientId, // mirror the Site's owner exactly (the estate owns its own)
        type: "website",
        name: s.name,
        identifier: s.domain?.name ?? null, // honest-null where the site has no domain
        crownJewel: s.crownJewel,
        dataSensitivityYears: s.dataSensitivityYears,
        ownershipVerified,
        sourceSiteId: s.id,
      },
    });
    created++;
  }
  return { created, existing };
}

/*
 * Phase B reads and writes on the AssetRecord (the record's first UI home). These READ and WRITE only the
 * AssetRecord (plus the one transitional website->Site sync below); they switch NO existing reader, touch
 * no capability, and move no score. HNDL and blast-radius still read Site unchanged.
 */

// One asset row for the client surface (the full detail a client sees of its own asset).
export type AssetRow = {
  id: string;
  clientId: string;
  type: AssetType;
  name: string;
  identifier: string | null;
  crownJewel: boolean;
  dataSensitivityYears: number | null;
  ownershipVerified: boolean;
  sourceSiteId: string | null;
};

// One per-client roll-up row for the estate surface: COUNTS ONLY, no single client's asset detail.
export type ClientAssetCounts = {
  clientId: string;
  clientName: string;
  assetCount: number;
  crownJewelCount: number;
  verifiedCount: number;
};

// Scope-aware assets read. A CLIENT scope sees its own assets in full; the ESTATE scope sees a portfolio
// roll-up of per-client COUNTS only (no single client's asset detail leaks across the boundary).
export type ScopeAssets =
  | { kind: "client"; clientId: string; clientName: string; assets: AssetRow[] }
  | { kind: "estate"; rollup: ClientAssetCounts[]; totalAssets: number };

export async function assetsForScope(orgId: string, scope: ActiveScope): Promise<ScopeAssets> {
  if (scope.kind === "client") {
    const rows = await prisma.assetRecord.findMany({
      where: { orgId, clientId: scope.clientId },
      orderBy: [{ crownJewel: "desc" }, { name: "asc" }],
    });
    return {
      kind: "client",
      clientId: scope.clientId,
      clientName: scope.clientName,
      assets: rows.map((a) => ({
        id: a.id,
        clientId: a.clientId,
        type: a.type,
        name: a.name,
        identifier: a.identifier,
        crownJewel: a.crownJewel,
        dataSensitivityYears: a.dataSensitivityYears,
        ownershipVerified: a.ownershipVerified,
        sourceSiteId: a.sourceSiteId,
      })),
    };
  }
  // Estate: per-client counts only. We never read a single client's asset rows into the estate view.
  const clients = await prisma.client.findMany({ where: { orgId }, select: { id: true, name: true }, orderBy: { name: "asc" } });
  const grouped = await prisma.assetRecord.groupBy({ by: ["clientId"], where: { orgId }, _count: { _all: true } });
  const crown = await prisma.assetRecord.groupBy({ by: ["clientId"], where: { orgId, crownJewel: true }, _count: { _all: true } });
  const verified = await prisma.assetRecord.groupBy({ by: ["clientId"], where: { orgId, ownershipVerified: true }, _count: { _all: true } });
  const countBy = (g: { clientId: string; _count: { _all: number } }[]) => new Map(g.map((r) => [r.clientId, r._count._all]));
  const all = countBy(grouped);
  const crownC = countBy(crown);
  const verC = countBy(verified);
  const rollup: ClientAssetCounts[] = clients.map((c) => ({
    clientId: c.id,
    clientName: c.name,
    assetCount: all.get(c.id) ?? 0,
    crownJewelCount: crownC.get(c.id) ?? 0,
    verifiedCount: verC.get(c.id) ?? 0,
  }));
  const totalAssets = rollup.reduce((n, r) => n + r.assetCount, 0);
  return { kind: "estate", rollup, totalAssets };
}

// Register an asset of ANY type. Ownership is candidate-until-verified, shown HONESTLY:
//   - a website/domain-bearing asset reuses the SAME isDomainScannable gate Site uses: ownershipVerified
//     is true only when the identifier matches a verified, scannable Domain in this org;
//   - a non-network asset (no identifier matching a verified domain) is OPERATOR-ASSERTED ownership,
//     persisted as ownershipVerified=false so the UI shows it as asserted, never auto-verified.
// It WRITES only the AssetRecord (sourceSiteId stays null: a freshly registered asset is not the
// transitional mirror of a Site). identifier is honest-null where the asset has no network identifier.
export type RegisterAssetInput = { clientId: string; type: AssetType; name: string; identifier?: string | null };
export type RegisterAssetResult = { ok: true; asset: AssetRow } | { ok: false; message: string };

export async function registerAsset(orgId: string, input: RegisterAssetInput): Promise<RegisterAssetResult> {
  const name = input.name.trim();
  if (!name) return { ok: false, message: "A name is required." };
  const client = await prisma.client.findFirst({ where: { id: input.clientId, orgId }, select: { id: true } });
  if (!client) return { ok: false, message: "That client was not found." };

  const identifier = input.identifier?.trim() ? input.identifier.trim() : null;

  // Candidate-until-verified: only a matching verified, scannable Domain in this org auto-verifies
  // ownership; everything else is operator-asserted (false), shown honestly as asserted.
  let ownershipVerified = false;
  if (identifier) {
    const dom = await prisma.domain.findFirst({ where: { orgId, name: identifier.toLowerCase() } });
    ownershipVerified = dom ? isDomainScannable(dom) : false;
  }

  const a = await prisma.assetRecord.create({
    data: { orgId, clientId: client.id, type: input.type, name, identifier, ownershipVerified, sourceSiteId: null },
  });
  return {
    ok: true,
    asset: { id: a.id, clientId: a.clientId, type: a.type, name: a.name, identifier: a.identifier, crownJewel: a.crownJewel, dataSensitivityYears: a.dataSensitivityYears, ownershipVerified: a.ownershipVerified, sourceSiteId: a.sourceSiteId },
  };
}

// Mark an AssetRecord crown-jewel and/or set its data-sensitivity lifetime. crownJewel unset = not a
// crown jewel; dataSensitivityYears unset = honest-null (no fabricated lifetime).
//
// PHASE E (the contract): the AssetRecord is the SINGLE SOURCE OF TRUTH. The mark writes ONLY the
// AssetRecord -- the transitional Phase-B dual-write that also synced crownJewel/dataSensitivityYears
// through to the linked Site is RETIRED, because HNDL and blast-radius now read the AssetRecord directly.
// `synced` is no longer a write-through; it is DERIVED: a website AssetRecord linked to a Site is one the
// Site-reading exposure surfaces (HNDL, blast-radius) read directly and immediately, so the caller still
// revalidates those views. A non-website asset composes into HNDL/the exposure graph along a grounded
// edge (shown honestly, never fabricated).
export type MarkAssetInput = { crownJewel: boolean; dataSensitivityYears: number | null };
export type MarkAssetResult = { ok: true; synced: boolean; asset: AssetRow } | { ok: false; message: string };

export async function markAsset(orgId: string, assetId: string, input: MarkAssetInput): Promise<MarkAssetResult> {
  const existing = await prisma.assetRecord.findFirst({ where: { id: assetId, orgId } });
  if (!existing) return { ok: false, message: "That asset was not found." };
  const dataSensitivityYears = input.dataSensitivityYears != null && Number.isFinite(input.dataSensitivityYears) && input.dataSensitivityYears > 0 ? Math.floor(input.dataSensitivityYears) : null;

  const a = await prisma.assetRecord.update({
    where: { id: existing.id },
    data: { crownJewel: input.crownJewel, dataSensitivityYears },
  });

  // No write-through: the mark wrote only the AssetRecord. `synced` is derived -- a website AssetRecord
  // linked to a Site is read directly by the Site-reading exposure surfaces, so the caller revalidates them.
  const synced = a.type === "website" && a.sourceSiteId != null;
  return {
    ok: true,
    synced,
    asset: { id: a.id, clientId: a.clientId, type: a.type, name: a.name, identifier: a.identifier, crownJewel: a.crownJewel, dataSensitivityYears: a.dataSensitivityYears, ownershipVerified: a.ownershipVerified, sourceSiteId: a.sourceSiteId },
  };
}

/*
 * Declare a grounded relationship in the exposure graph (Phase C1, additive structure). The SOURCE is a
 * non-website AssetRecord (a graph node); the TARGET is either another non-website asset (asset -> asset)
 * or a Site (asset -> website, which honestly points at the Site, the website's real representation). The
 * edge is OPERATOR-DECLARED, so it is candidate-until-verified -- never an assumed or default-reachable
 * edge. Client-boundary: both endpoints must belong to the same client. It WRITES only AssetEdge, switches
 * no reader, and moves no score; existing graph reasoning does not read it yet.
 */
export type DeclareRelationshipInput = { fromAssetId: string; toAssetId?: string | null; toSiteId?: string | null; relation: string };
export type DeclareRelationshipResult = { ok: true; edge: { id: string; fromAssetId: string; toAssetId: string | null; toSiteId: string | null; relation: string; source: "operator_declared"; candidate: true } } | { ok: false; message: string };

export async function declareAssetRelationship(orgId: string, input: DeclareRelationshipInput): Promise<DeclareRelationshipResult> {
  const relation = input.relation.trim();
  if (!relation) return { ok: false, message: "A relationship label is required." };
  const toAssetId = input.toAssetId?.trim() || null;
  const toSiteId = input.toSiteId?.trim() || null;
  if ((toAssetId ? 1 : 0) + (toSiteId ? 1 : 0) !== 1) return { ok: false, message: "Pick exactly one target: another asset or a website." };

  const from = await prisma.assetRecord.findFirst({ where: { id: input.fromAssetId, orgId } });
  if (!from) return { ok: false, message: "The source asset was not found." };
  if (from.type === "website") return { ok: false, message: "A website asset is represented by its site; declare relationships from a non-website asset." };

  // Target validation + client-boundary (both endpoints belong to the same client). No self-edge.
  if (toAssetId) {
    if (toAssetId === from.id) return { ok: false, message: "An asset cannot link to itself." };
    const to = await prisma.assetRecord.findFirst({ where: { id: toAssetId, orgId } });
    if (!to) return { ok: false, message: "The target asset was not found." };
    if (to.clientId !== from.clientId) return { ok: false, message: "Both assets must belong to the same client." };
    if (to.type === "website") return { ok: false, message: "Link to a website through its site, not the website asset record." };
  } else if (toSiteId) {
    const site = await prisma.site.findFirst({ where: { id: toSiteId, orgId }, select: { clientId: true } });
    if (!site) return { ok: false, message: "The target website was not found." };
    if (site.clientId !== from.clientId) return { ok: false, message: "The website must belong to the same client as the asset." };
  }

  const edge = await prisma.assetEdge.create({
    data: { orgId, clientId: from.clientId, fromAssetId: from.id, toAssetId, toSiteId, relation, source: "operator_declared" },
  });
  return { ok: true, edge: { id: edge.id, fromAssetId: edge.fromAssetId, toAssetId: edge.toAssetId, toSiteId: edge.toSiteId, relation: edge.relation, source: "operator_declared", candidate: true } };
}

/*
 * Phase D0 (enabling extension): the readers that branch on a finding's entityType need to resolve a
 * finding attributed to an AssetRecord (entityType "asset-record", entityId = the AssetRecord id). This is
 * the one shared resolver. A WEBSITE asset mirrors its Site (sourceSiteId), so a website asset-record
 * finding can resolve to the linked Site; a non-website asset resolves to itself and its owning client.
 * Nothing emits asset-record findings yet, so in practice this resolves nothing; it is wired now so a
 * later sub-phase can attribute a capability's findings to an AssetRecord and have them scope, group and
 * report correctly. Read-only; moves no score.
 */
export const ASSET_RECORD_ENTITY_TYPE = "asset-record";

export type AssetFindingResolution = {
  assetId: string;
  clientId: string; // the owning client (the scope + attribution key); client-boundary-safe
  clientName: string | null; // the owning client's brand, for report attribution
  type: AssetType;
  name: string;
  crownJewel: boolean;
  sourceSiteId: string | null; // the linked Site for a website asset (the dual-write mirror), else null
};

export async function resolveAssetFindings(orgId: string, assetRecordIds: string[]): Promise<Map<string, AssetFindingResolution>> {
  const ids = [...new Set(assetRecordIds)].filter(Boolean);
  if (ids.length === 0) return new Map();
  const rows = await prisma.assetRecord.findMany({
    where: { orgId, id: { in: ids } },
    select: { id: true, clientId: true, type: true, name: true, crownJewel: true, sourceSiteId: true, client: { select: { name: true } } },
  });
  return new Map(rows.map((r) => [r.id, { assetId: r.id, clientId: r.clientId, clientName: r.client?.name ?? null, type: r.type, name: r.name, crownJewel: r.crownJewel, sourceSiteId: r.sourceSiteId }]));
}

// The AssetRecord ids owned by a client (the scoping key for that client's asset-record findings). Mirrors
// the existing site-scoping (a client's own sites): a client's findings include its own assets' findings.
export async function assetRecordIdsForClient(orgId: string, clientId: string): Promise<string[]> {
  const rows = await prisma.assetRecord.findMany({ where: { orgId, clientId }, select: { id: true } });
  return rows.map((r) => r.id);
}

/*
 * The shared HOST-ASSET RESOLVER (Phase D1+; reused by every host-capability switch). Find-or-create the
 * AssetRecord for an agent's host, owned by that client. The host string is the addressable identifier
 * (honest: it is what the agent reports). Ownership is OPERATOR-ASSERTED (ownershipVerified false): the
 * agent is enrolled under a signed two-party authorization, which is asserted ownership, not the
 * domain-verified scanning gate a website uses. Idempotent: the same (client, host, type) resolves to the
 * same record, never a duplicate (the reconcile flow ingests one host's evidence at a time, so the
 * find-then-create is safe). AD (a domain service, not one box) resolves as `system`; a single box is
 * `host`. Read-mostly; moves no score.
 */
export async function resolveHostAsset(
  orgId: string,
  clientId: string,
  host: string,
  opts: { type?: "host" | "system" } = {}
): Promise<string> {
  const type = opts.type ?? "host";
  const identifier = host.trim();
  const existing = await prisma.assetRecord.findFirst({ where: { orgId, clientId, type, identifier }, select: { id: true } });
  if (existing) return existing.id;
  const created = await prisma.assetRecord.create({
    data: { orgId, clientId, type, name: host, identifier, ownershipVerified: false },
  });
  return created.id;
}

/*
 * The WEBAPP-ASSET RESOLVER (Phase D6): resolve the website AssetRecord linked to a Site by sourceSiteId
 * (the website asset the Phase A backfill created), so the WordPress plugin's APP-LEVEL findings attribute
 * to it. Find-or-create, mirroring the backfill exactly (type website, sourceSiteId, identifier = the
 * domain, ownershipVerified = the same isDomainScannable gate, crownJewel / lifetime copied from the Site),
 * so a Site created after the backfill still resolves to its one website asset. Idempotent: sourceSiteId is
 * unique, so the same Site always resolves to the same record, never a duplicate. cms-inventory is NOT
 * routed here: it stays attributed to the Site (and keeps its outside-in supersede). Read-mostly; no score.
 */
export async function resolveWebappAsset(orgId: string, siteId: string): Promise<string> {
  const existing = await prisma.assetRecord.findUnique({ where: { sourceSiteId: siteId }, select: { id: true } });
  if (existing) return existing.id;
  const site = await prisma.site.findFirst({ where: { id: siteId, orgId }, include: { domain: true } });
  if (!site) throw new Error(`resolveWebappAsset: site ${siteId} not found in org ${orgId}`);
  const created = await prisma.assetRecord.create({
    data: {
      orgId: site.orgId,
      clientId: site.clientId,
      type: "website",
      name: site.name,
      identifier: site.domain?.name ?? null,
      crownJewel: site.crownJewel,
      dataSensitivityYears: site.dataSensitivityYears,
      ownershipVerified: site.domain ? isDomainScannable(site.domain) : false,
      sourceSiteId: site.id,
    },
  });
  return created.id;
}
