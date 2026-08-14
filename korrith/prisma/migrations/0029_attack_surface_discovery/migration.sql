-- DiscoveredAsset: an outside-in discovered external asset, a CANDIDATE until ownership is verified.
CREATE TABLE "DiscoveredAsset" (
  "id" TEXT NOT NULL,
  "orgId" TEXT NOT NULL,
  "clientId" TEXT NOT NULL,
  "hostname" TEXT NOT NULL,
  "source" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'candidate',
  "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "evidence" JSONB,
  CONSTRAINT "DiscoveredAsset_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "DiscoveredAsset_orgId_clientId_hostname_key" ON "DiscoveredAsset"("orgId", "clientId", "hostname");
CREATE INDEX "DiscoveredAsset_orgId_clientId_idx" ON "DiscoveredAsset"("orgId", "clientId");
CREATE INDEX "DiscoveredAsset_orgId_status_idx" ON "DiscoveredAsset"("orgId", "status");

-- AssetDiscoveryRun: an honest run log for every discovery run.
CREATE TABLE "AssetDiscoveryRun" (
  "id" TEXT NOT NULL,
  "orgId" TEXT NOT NULL,
  "clientId" TEXT,
  "status" TEXT NOT NULL,
  "discovered" INTEGER NOT NULL DEFAULT 0,
  "newCount" INTEGER NOT NULL DEFAULT 0,
  "error" TEXT,
  "ranAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AssetDiscoveryRun_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "AssetDiscoveryRun_orgId_ranAt_idx" ON "AssetDiscoveryRun"("orgId", "ranAt");
