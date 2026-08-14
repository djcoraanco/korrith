-- AlterTable
ALTER TABLE "Insight" ADD COLUMN     "resolutionEvidence" JSONB;

-- AlterTable
ALTER TABLE "SweepRun" ADD COLUMN     "minCertDays" INTEGER,
ADD COLUMN     "sevCritical" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sevHigh" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sevInfo" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sevLow" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "sevMedium" INTEGER NOT NULL DEFAULT 0;

-- CreateTable
CREATE TABLE "Alert" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scope" TEXT NOT NULL DEFAULT 'client',
    "clientId" TEXT,
    "clientName" TEXT,
    "type" TEXT NOT NULL,
    "severity" "Severity" NOT NULL DEFAULT 'medium',
    "title" TEXT NOT NULL,
    "detail" TEXT,
    "dedupeKey" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'active',
    "dispatchedVia" TEXT NOT NULL DEFAULT 'none',
    "payload" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "clearedAt" TIMESTAMP(3),

    CONSTRAINT "Alert_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Alert_orgId_status_createdAt_idx" ON "Alert"("orgId", "status", "createdAt");

-- CreateIndex
CREATE INDEX "Alert_orgId_clientId_createdAt_idx" ON "Alert"("orgId", "clientId", "createdAt");

-- CreateIndex
CREATE INDEX "Alert_orgId_dedupeKey_status_idx" ON "Alert"("orgId", "dedupeKey", "status");

-- CreateIndex
CREATE INDEX "SweepRun_orgId_scope_clientId_createdAt_idx" ON "SweepRun"("orgId", "scope", "clientId", "createdAt");
