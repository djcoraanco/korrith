-- CreateEnum
CREATE TYPE "HostAgentStatus" AS ENUM ('pending', 'active', 'revoked');

-- CreateTable
CREATE TABLE "HostAgent" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT,
    "host" TEXT NOT NULL,
    "publicKey" TEXT NOT NULL,
    "credentialHash" TEXT NOT NULL,
    "status" "HostAgentStatus" NOT NULL DEFAULT 'active',
    "capabilities" TEXT[],
    "enrolledAt" TIMESTAMP(3),
    "lastSeenAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "HostAgent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "HostAgentEnrollmentToken" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT,
    "host" TEXT NOT NULL,
    "capabilities" TEXT[],
    "tokenHash" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "usedAt" TIMESTAMP(3),
    "usedByAgentId" TEXT,
    "createdBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "HostAgentEnrollmentToken_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "HostAgentEvidence" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "clientId" TEXT,
    "host" TEXT NOT NULL,
    "capability" TEXT NOT NULL,
    "nonce" TEXT NOT NULL,
    "issuedAt" TIMESTAMP(3) NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "payload" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "HostAgentEvidence_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "HostAgent_orgId_idx" ON "HostAgent"("orgId");
CREATE INDEX "HostAgent_orgId_clientId_idx" ON "HostAgent"("orgId", "clientId");
CREATE INDEX "HostAgent_orgId_status_idx" ON "HostAgent"("orgId", "status");
CREATE UNIQUE INDEX "HostAgentEnrollmentToken_tokenHash_key" ON "HostAgentEnrollmentToken"("tokenHash");
CREATE INDEX "HostAgentEnrollmentToken_orgId_idx" ON "HostAgentEnrollmentToken"("orgId");
CREATE UNIQUE INDEX "HostAgentEvidence_agentId_nonce_key" ON "HostAgentEvidence"("agentId", "nonce");
CREATE INDEX "HostAgentEvidence_orgId_idx" ON "HostAgentEvidence"("orgId");
CREATE INDEX "HostAgentEvidence_orgId_clientId_capability_idx" ON "HostAgentEvidence"("orgId", "clientId", "capability");

-- AddForeignKey
ALTER TABLE "HostAgent" ADD CONSTRAINT "HostAgent_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "HostAgentEnrollmentToken" ADD CONSTRAINT "HostAgentEnrollmentToken_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "HostAgentEvidence" ADD CONSTRAINT "HostAgentEvidence_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
