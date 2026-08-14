-- AlterTable
ALTER TABLE "Insight" ADD COLUMN     "validatedAt" TIMESTAMP(3),
ADD COLUMN     "validationAttemptedAt" TIMESTAMP(3),
ADD COLUMN     "validationEvidence" JSONB,
ADD COLUMN     "validationStatus" TEXT;

