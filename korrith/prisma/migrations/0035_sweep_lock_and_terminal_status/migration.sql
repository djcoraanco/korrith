-- AlterTable: definitive terminal status on every sweep run
ALTER TABLE "SweepRun" ADD COLUMN     "status" TEXT NOT NULL DEFAULT 'completed',
ADD COLUMN     "incompleteCount" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "incompleteCapabilities" TEXT[] DEFAULT ARRAY[]::TEXT[],
ADD COLUMN     "failureReason" TEXT;

-- CreateTable: the authoritative DB-backed sweep lock
CREATE TABLE "SweepLock" (
    "orgId" TEXT NOT NULL,
    "holder" TEXT NOT NULL,
    "acquiredAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SweepLock_pkey" PRIMARY KEY ("orgId")
);

-- CreateIndex
CREATE INDEX "SweepLock_expiresAt_idx" ON "SweepLock"("expiresAt");
