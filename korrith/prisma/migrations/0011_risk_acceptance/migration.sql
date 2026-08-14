-- Risk acceptance: a documented, auditable accepted state distinct from open/resolved,
-- with the rationale, actor, timestamp and the material signature at acceptance.
ALTER TYPE "InsightState" ADD VALUE IF NOT EXISTS 'accepted';

ALTER TABLE "Insight" ADD COLUMN "acceptedAt" TIMESTAMP(3);
ALTER TABLE "Insight" ADD COLUMN "acceptedBy" TEXT;
ALTER TABLE "Insight" ADD COLUMN "acceptanceRationale" TEXT;
ALTER TABLE "Insight" ADD COLUMN "acceptSignature" TEXT;
