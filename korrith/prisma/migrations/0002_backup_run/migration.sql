-- CreateEnum
CREATE TYPE "BackupKind" AS ENUM ('backup', 'restore_test');

-- CreateEnum
CREATE TYPE "BackupStatus" AS ENUM ('success', 'failed');

-- CreateTable
CREATE TABLE "BackupRun" (
    "id" TEXT NOT NULL,
    "kind" "BackupKind" NOT NULL DEFAULT 'backup',
    "status" "BackupStatus" NOT NULL DEFAULT 'success',
    "location" TEXT,
    "sizeBytes" BIGINT,
    "durationMs" INTEGER,
    "detail" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "BackupRun_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "BackupRun_kind_status_createdAt_idx" ON "BackupRun"("kind", "status", "createdAt");

