-- AlterTable: add the instability acknowledgment for adversary-emulation authorizations.
ALTER TABLE "ActiveTestAuthorization"
  ADD COLUMN "instabilityAck" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "instabilityAckBy" TEXT,
  ADD COLUMN "instabilityAckAt" TIMESTAMP(3);
