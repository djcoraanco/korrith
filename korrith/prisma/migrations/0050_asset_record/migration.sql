-- The general AssetRecord: the PURELY ADDITIVE foundation of the asset-centric model. A NEW, separate
-- model from the legacy "Asset" (a server/host a Site lives on). Nothing reads it yet; no existing reader
-- switches; no Site column is removed. It creates the table with the FULL AssetType set, then backfills
-- one website AssetRecord per existing Site, mirroring the Site's owner and properties.

-- CreateEnum
CREATE TYPE "AssetType" AS ENUM ('website', 'webapp', 'software', 'system', 'host', 'database', 'data_store', 'cloud_account', 'network_device', 'api', 'other');

-- CreateTable
CREATE TABLE "AssetRecord" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "type" "AssetType" NOT NULL DEFAULT 'other',
    "name" TEXT NOT NULL,
    "identifier" TEXT,
    "crownJewel" BOOLEAN NOT NULL DEFAULT false,
    "dataSensitivityYears" INTEGER,
    "ownershipVerified" BOOLEAN NOT NULL DEFAULT false,
    "sourceSiteId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AssetRecord_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "AssetRecord_sourceSiteId_key" ON "AssetRecord"("sourceSiteId");
CREATE INDEX "AssetRecord_orgId_idx" ON "AssetRecord"("orgId");
CREATE INDEX "AssetRecord_clientId_idx" ON "AssetRecord"("clientId");
CREATE INDEX "AssetRecord_type_idx" ON "AssetRecord"("type");

-- AddForeignKey
ALTER TABLE "AssetRecord" ADD CONSTRAINT "AssetRecord_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AssetRecord" ADD CONSTRAINT "AssetRecord_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "Client"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Backfill: one website AssetRecord per existing Site, owned by the same Client the Site is owned by
-- (the estate owns its own sites exactly as Site ownership works today: Site.clientId is mirrored), with
-- crownJewel, dataSensitivityYears and the ownership-verified gate copied. ownershipVerified replicates
-- isDomainScannable (verified AND has evidence AND not pending root approval). identifier is the site's
-- domain name, honest-null where the site has no domain. Idempotent: the unique sourceSiteId makes a
-- re-run insert nothing (ON CONFLICT DO NOTHING).
INSERT INTO "AssetRecord" ("id", "orgId", "clientId", "type", "name", "identifier", "crownJewel", "dataSensitivityYears", "ownershipVerified", "sourceSiteId", "createdAt", "updatedAt")
SELECT
    gen_random_uuid()::text,
    s."orgId",
    s."clientId",
    'website'::"AssetType",
    s."name",
    d."name",
    s."crownJewel",
    s."dataSensitivityYears",
    COALESCE(d."verificationStatus" = 'verified' AND d."verificationEvidence" IS NOT NULL AND (d."rootApproval" IS NULL OR d."rootApproval" <> 'pending-approval'), false),
    s."id",
    now(),
    now()
FROM "Site" s
LEFT JOIN "Domain" d ON d."siteId" = s."id"
ON CONFLICT ("sourceSiteId") DO NOTHING;
