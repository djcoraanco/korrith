-- ImpersonationDomain: a real lookalike/impersonation domain for a client's brand (grounded by a signal).
CREATE TABLE "ImpersonationDomain" (
  "id" TEXT NOT NULL,
  "orgId" TEXT NOT NULL,
  "clientId" TEXT NOT NULL,
  "brandDomain" TEXT NOT NULL,
  "candidate" TEXT NOT NULL,
  "technique" TEXT NOT NULL,
  "signals" TEXT[],
  "registeredAt" TIMESTAMP(3),
  "severity" "Severity" NOT NULL,
  "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "evidence" JSONB,
  CONSTRAINT "ImpersonationDomain_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "ImpersonationDomain_orgId_clientId_candidate_key" ON "ImpersonationDomain"("orgId", "clientId", "candidate");
CREATE INDEX "ImpersonationDomain_orgId_clientId_idx" ON "ImpersonationDomain"("orgId", "clientId");

-- ImpersonationScanRun: an honest run log.
CREATE TABLE "ImpersonationScanRun" (
  "id" TEXT NOT NULL,
  "orgId" TEXT NOT NULL,
  "clientId" TEXT,
  "status" TEXT NOT NULL,
  "candidatesChecked" INTEGER NOT NULL DEFAULT 0,
  "hitCount" INTEGER NOT NULL DEFAULT 0,
  "newCount" INTEGER NOT NULL DEFAULT 0,
  "error" TEXT,
  "ranAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ImpersonationScanRun_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "ImpersonationScanRun_orgId_ranAt_idx" ON "ImpersonationScanRun"("orgId", "ranAt");
