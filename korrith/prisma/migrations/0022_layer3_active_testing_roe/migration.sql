-- CreateEnum
CREATE TYPE "ActiveTestAuthorizationStatus" AS ENUM ('draft', 'client_signed', 'active', 'rejected', 'revoked');

-- CreateTable
CREATE TABLE "ActiveTestAuthorization" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT,
    "owned" BOOLEAN NOT NULL DEFAULT false,
    "engagementRef" TEXT NOT NULL,
    "targetHosts" TEXT[],
    "targetDomains" TEXT[],
    "testTypes" TEXT[],
    "intensity" TEXT NOT NULL,
    "environment" TEXT NOT NULL,
    "startsAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "authorizedBy" TEXT NOT NULL,
    "status" "ActiveTestAuthorizationStatus" NOT NULL DEFAULT 'draft',
    "aupProvider" TEXT,
    "aupAttestedBy" TEXT,
    "aupAttestedAt" TIMESTAMP(3),
    "signLinkTokenHash" TEXT,
    "signLinkIssuedAt" TIMESTAMP(3),
    "signLinkExpiresAt" TIMESTAMP(3),
    "clientSignedBy" TEXT,
    "clientSignedTitle" TEXT,
    "clientSignedAt" TIMESTAMP(3),
    "clientSignMeta" JSONB,
    "consentVersion" TEXT,
    "consentHash" TEXT,
    "consentAckAt" TIMESTAMP(3),
    "countersignedBy" TEXT,
    "countersignedAt" TIMESTAMP(3),
    "rejectedReason" TEXT,
    "rejectedAt" TIMESTAMP(3),
    "executedPdf" BYTEA,
    "executedAgreementAt" TIMESTAMP(3),
    "armedAt" TIMESTAMP(3),
    "armedBy" TEXT,
    "armExpiresAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ActiveTestAuthorization_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ActiveTestKillSwitch" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "tripped" BOOLEAN NOT NULL DEFAULT false,
    "trippedAt" TIMESTAMP(3),
    "trippedBy" TEXT,
    "trippedReason" TEXT,
    "resetAt" TIMESTAMP(3),
    "resetBy" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ActiveTestKillSwitch_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ActiveTestAuthorization_signLinkTokenHash_key" ON "ActiveTestAuthorization"("signLinkTokenHash");

-- CreateIndex
CREATE INDEX "ActiveTestAuthorization_orgId_idx" ON "ActiveTestAuthorization"("orgId");

-- CreateIndex
CREATE INDEX "ActiveTestAuthorization_orgId_clientId_idx" ON "ActiveTestAuthorization"("orgId", "clientId");

-- CreateIndex
CREATE INDEX "ActiveTestAuthorization_orgId_status_idx" ON "ActiveTestAuthorization"("orgId", "status");

-- CreateIndex
CREATE UNIQUE INDEX "ActiveTestKillSwitch_orgId_key" ON "ActiveTestKillSwitch"("orgId");

-- AddForeignKey
ALTER TABLE "ActiveTestAuthorization" ADD CONSTRAINT "ActiveTestAuthorization_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ActiveTestKillSwitch" ADD CONSTRAINT "ActiveTestKillSwitch_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

