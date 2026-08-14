-- Verifiable proof-of-non-exposure (1.4): a tested-absent claim bounded to EXACTLY a real executed test
-- that ran and returned absent (a finding closed by a genuine verifying re-scan). An untested exposure
-- is honest-unavailable and is NEVER recorded here. A bounded, queryable, custody-anchored negative.
CREATE TABLE "NonExposureClaim" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "exposure" TEXT NOT NULL,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT NOT NULL,
    "testedAt" TIMESTAMP(3) NOT NULL,
    "verifyingScanEventId" TEXT NOT NULL,
    "proofHash" TEXT NOT NULL,
    "custodyRef" TEXT,
    "attestationId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "NonExposureClaim_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "NonExposureClaim_orgId_scopeKey_findingId_verifyingScanEventId_key" ON "NonExposureClaim"("orgId", "scopeKey", "findingId", "verifyingScanEventId");
CREATE INDEX "NonExposureClaim_orgId_scopeKey_idx" ON "NonExposureClaim"("orgId", "scopeKey");
