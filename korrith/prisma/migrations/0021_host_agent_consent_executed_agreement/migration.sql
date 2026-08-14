-- AlterTable
ALTER TABLE "HostAgentAuthorization" ADD COLUMN     "consentAckAt" TIMESTAMP(3),
ADD COLUMN     "consentHash" TEXT,
ADD COLUMN     "consentVersion" TEXT,
ADD COLUMN     "executedAgreementAt" TIMESTAMP(3),
ADD COLUMN     "executedPdf" BYTEA;

