-- CreateEnum
CREATE TYPE "HostAgentAuthorizationStatus" AS ENUM ('active', 'revoked');

-- CreateTable
CREATE TABLE "HostAgentAuthorization" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "owned" BOOLEAN NOT NULL DEFAULT false,
    "engagementRef" TEXT NOT NULL,
    "hosts" TEXT[],
    "capabilities" TEXT[],
    "authorizedBy" TEXT NOT NULL,
    "acknowledgedBy" TEXT NOT NULL,
    "startsAt" TIMESTAMP(3) NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "status" "HostAgentAuthorizationStatus" NOT NULL DEFAULT 'active',
    "revokedAt" TIMESTAMP(3),
    "createdBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "HostAgentAuthorization_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "HostAgentAuthorization_orgId_idx" ON "HostAgentAuthorization"("orgId");

-- CreateIndex
CREATE INDEX "HostAgentAuthorization_orgId_clientId_idx" ON "HostAgentAuthorization"("orgId", "clientId");

-- CreateIndex
CREATE INDEX "HostAgentAuthorization_orgId_clientId_status_idx" ON "HostAgentAuthorization"("orgId", "clientId", "status");

-- AddForeignKey
ALTER TABLE "HostAgentAuthorization" ADD CONSTRAINT "HostAgentAuthorization_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

