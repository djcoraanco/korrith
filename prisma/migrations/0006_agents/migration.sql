-- CreateEnum
CREATE TYPE "AgentKind" AS ENUM ('builtin', 'custom');

-- CreateTable
CREATE TABLE "AgentDefinition" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "agentId" TEXT NOT NULL,
    "kind" "AgentKind" NOT NULL DEFAULT 'custom',
    "name" TEXT NOT NULL,
    "description" TEXT,
    "target" TEXT,
    "cadenceMinutes" INTEGER NOT NULL DEFAULT 1440,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AgentDefinition_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AgentDefinition_orgId_idx" ON "AgentDefinition"("orgId");

-- CreateIndex
CREATE UNIQUE INDEX "AgentDefinition_orgId_agentId_key" ON "AgentDefinition"("orgId", "agentId");

-- AddForeignKey
ALTER TABLE "AgentDefinition" ADD CONSTRAINT "AgentDefinition_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
