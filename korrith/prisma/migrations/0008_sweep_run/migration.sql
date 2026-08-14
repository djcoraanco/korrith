-- CreateTable
CREATE TABLE "SweepRun" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scope" TEXT NOT NULL DEFAULT 'client',
    "clientId" TEXT,
    "clientName" TEXT,
    "domains" TEXT[],
    "triggeredByType" TEXT NOT NULL DEFAULT 'user',
    "triggeredByUserId" TEXT,
    "triggeredByLabel" TEXT NOT NULL,
    "reportId" TEXT,
    "score" INTEGER,
    "grade" TEXT,
    "openFindings" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SweepRun_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "SweepRun_orgId_createdAt_idx" ON "SweepRun"("orgId", "createdAt");

-- CreateIndex
CREATE INDEX "SweepRun_orgId_clientId_createdAt_idx" ON "SweepRun"("orgId", "clientId", "createdAt");
