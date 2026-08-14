-- AssetEdge: a grounded relationship in the exposure graph. PURELY ADDITIVE structure (Phase C1). A new
-- table and enum; nothing existing changes shape, no column is removed, and no existing graph consumer
-- reads it. It connects a source AssetRecord to a target that is either another AssetRecord (asset ->
-- asset) or a Site (asset -> website), carrying its SOURCE (operator_declared | evidence_observed), never
-- assumed or defaulted. An asset with no edge is honestly isolated.

-- CreateEnum
CREATE TYPE "AssetEdgeSource" AS ENUM ('operator_declared', 'evidence_observed');

-- CreateTable
CREATE TABLE "AssetEdge" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "fromAssetId" TEXT NOT NULL,
    "toAssetId" TEXT,
    "toSiteId" TEXT,
    "relation" TEXT NOT NULL,
    "source" "AssetEdgeSource" NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AssetEdge_pkey" PRIMARY KEY ("id")
);

-- Exactly one of toAssetId / toSiteId is set (an edge targets one node, never zero or both).
ALTER TABLE "AssetEdge" ADD CONSTRAINT "AssetEdge_one_target"
    CHECK ((("toAssetId" IS NOT NULL)::int + ("toSiteId" IS NOT NULL)::int) = 1);

-- CreateIndex
CREATE INDEX "AssetEdge_orgId_idx" ON "AssetEdge"("orgId");
CREATE INDEX "AssetEdge_clientId_idx" ON "AssetEdge"("clientId");
CREATE INDEX "AssetEdge_fromAssetId_idx" ON "AssetEdge"("fromAssetId");
CREATE INDEX "AssetEdge_toAssetId_idx" ON "AssetEdge"("toAssetId");
CREATE INDEX "AssetEdge_toSiteId_idx" ON "AssetEdge"("toSiteId");

-- AddForeignKey
ALTER TABLE "AssetEdge" ADD CONSTRAINT "AssetEdge_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AssetEdge" ADD CONSTRAINT "AssetEdge_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "Client"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AssetEdge" ADD CONSTRAINT "AssetEdge_fromAssetId_fkey" FOREIGN KEY ("fromAssetId") REFERENCES "AssetRecord"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AssetEdge" ADD CONSTRAINT "AssetEdge_toAssetId_fkey" FOREIGN KEY ("toAssetId") REFERENCES "AssetRecord"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AssetEdge" ADD CONSTRAINT "AssetEdge_toSiteId_fkey" FOREIGN KEY ("toSiteId") REFERENCES "Site"("id") ON DELETE CASCADE ON UPDATE CASCADE;
