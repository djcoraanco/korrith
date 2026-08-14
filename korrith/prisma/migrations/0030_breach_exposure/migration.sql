-- BreachExposure: a confirmed breach/stealer exposure of a client's own verified asset. PII discipline:
-- stores ONLY a sha256 fingerprint of the secret plus metadata, NEVER the plaintext secret.
CREATE TABLE "BreachExposure" (
  "id" TEXT NOT NULL,
  "orgId" TEXT NOT NULL,
  "clientId" TEXT NOT NULL,
  "asset" TEXT NOT NULL,
  "exposureType" TEXT NOT NULL,
  "sourceType" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "breachDate" TIMESTAMP(3),
  "count" INTEGER NOT NULL DEFAULT 1,
  "severity" "Severity" NOT NULL,
  "insightId" TEXT,
  "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "BreachExposure_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BreachExposure_orgId_clientId_asset_fingerprint_key" ON "BreachExposure"("orgId", "clientId", "asset", "fingerprint");
CREATE INDEX "BreachExposure_orgId_clientId_idx" ON "BreachExposure"("orgId", "clientId");

-- BreachIntelRun: an honest run log (unavailable / stale / empty / ok).
CREATE TABLE "BreachIntelRun" (
  "id" TEXT NOT NULL,
  "orgId" TEXT NOT NULL,
  "clientId" TEXT,
  "status" TEXT NOT NULL,
  "hitCount" INTEGER NOT NULL DEFAULT 0,
  "error" TEXT,
  "ranAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "BreachIntelRun_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "BreachIntelRun_orgId_ranAt_idx" ON "BreachIntelRun"("orgId", "ranAt");
