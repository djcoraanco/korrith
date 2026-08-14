-- CreateTable
CREATE TABLE "WpScanCache" (
    "cacheKey" TEXT NOT NULL,
    "cves" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "fetchedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "WpScanCache_pkey" PRIMARY KEY ("cacheKey")
);

-- CreateIndex
CREATE INDEX "WpScanCache_fetchedAt_idx" ON "WpScanCache"("fetchedAt");

-- RenameIndex
ALTER INDEX "AssuranceEvidenceEvent_orgId_scopeKey_eventType_refId_conten_ke" RENAME TO "AssuranceEvidenceEvent_orgId_scopeKey_eventType_refId_conte_key";
