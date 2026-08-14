-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateEnum
CREATE TYPE "OrgType" AS ENUM ('operator', 'client');

-- CreateEnum
CREATE TYPE "UserRole" AS ENUM ('owner', 'admin', 'member');

-- CreateEnum
CREATE TYPE "ClientStatus" AS ENUM ('active', 'prospect', 'paused', 'archived');

-- CreateEnum
CREATE TYPE "WebsiteStatus" AS ENUM ('live', 'staging', 'offline', 'archived');

-- CreateEnum
CREATE TYPE "AuthorType" AS ENUM ('user', 'argus', 'automation');

-- CreateEnum
CREATE TYPE "LogScope" AS ENUM ('platform', 'module', 'client', 'website');

-- CreateEnum
CREATE TYPE "TargetType" AS ENUM ('platform', 'module', 'client', 'website');

-- CreateEnum
CREATE TYPE "ChangeType" AS ENUM ('major', 'minor', 'patch');

-- CreateEnum
CREATE TYPE "InsightKind" AS ENUM ('risk', 'action', 'opportunity');

-- CreateEnum
CREATE TYPE "InsightStatus" AS ENUM ('new', 'seen', 'done', 'dismissed');

-- CreateEnum
CREATE TYPE "RunStatus" AS ENUM ('queued', 'running', 'success', 'failed');

-- CreateTable
CREATE TABLE "Org" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" "OrgType" NOT NULL DEFAULT 'operator',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Org_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "name" TEXT,
    "passwordHash" TEXT,
    "role" "UserRole" NOT NULL DEFAULT 'member',
    "orgId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Client" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "status" "ClientStatus" NOT NULL DEFAULT 'active',
    "contactName" TEXT,
    "contactEmail" TEXT,
    "contactPhone" TEXT,
    "notes" TEXT,
    "orgId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Client_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Website" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "status" "WebsiteStatus" NOT NULL DEFAULT 'live',
    "clientId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Website_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ModuleState" (
    "id" TEXT NOT NULL,
    "moduleId" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "settings" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ModuleState_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "VersionLogEntry" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "authorType" "AuthorType" NOT NULL DEFAULT 'user',
    "authorId" TEXT,
    "authorName" TEXT,
    "scope" "LogScope" NOT NULL,
    "targetType" "TargetType" NOT NULL,
    "targetId" TEXT,
    "targetLabel" TEXT,
    "changeType" "ChangeType" NOT NULL DEFAULT 'minor',
    "title" TEXT NOT NULL,
    "description" TEXT,
    "links" JSONB NOT NULL DEFAULT '[]',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "VersionLogEntry_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ArgusInsight" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "kind" "InsightKind" NOT NULL,
    "title" TEXT NOT NULL,
    "body" TEXT NOT NULL,
    "priority" INTEGER NOT NULL DEFAULT 3,
    "status" "InsightStatus" NOT NULL DEFAULT 'new',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ArgusInsight_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AutomationRun" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "workflow" TEXT NOT NULL,
    "status" "RunStatus" NOT NULL DEFAULT 'queued',
    "startedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" TIMESTAMP(3),
    "summary" TEXT,

    CONSTRAINT "AutomationRun_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE INDEX "User_orgId_idx" ON "User"("orgId");

-- CreateIndex
CREATE INDEX "Client_orgId_idx" ON "Client"("orgId");

-- CreateIndex
CREATE INDEX "Website_clientId_idx" ON "Website"("clientId");

-- CreateIndex
CREATE INDEX "ModuleState_orgId_idx" ON "ModuleState"("orgId");

-- CreateIndex
CREATE UNIQUE INDEX "ModuleState_orgId_moduleId_key" ON "ModuleState"("orgId", "moduleId");

-- CreateIndex
CREATE INDEX "VersionLogEntry_orgId_idx" ON "VersionLogEntry"("orgId");

-- CreateIndex
CREATE INDEX "VersionLogEntry_orgId_scope_idx" ON "VersionLogEntry"("orgId", "scope");

-- CreateIndex
CREATE INDEX "VersionLogEntry_orgId_targetType_targetId_idx" ON "VersionLogEntry"("orgId", "targetType", "targetId");

-- CreateIndex
CREATE INDEX "VersionLogEntry_orgId_changeType_idx" ON "VersionLogEntry"("orgId", "changeType");

-- CreateIndex
CREATE INDEX "ArgusInsight_orgId_idx" ON "ArgusInsight"("orgId");

-- CreateIndex
CREATE INDEX "ArgusInsight_orgId_status_idx" ON "ArgusInsight"("orgId", "status");

-- CreateIndex
CREATE INDEX "AutomationRun_orgId_idx" ON "AutomationRun"("orgId");

-- AddForeignKey
ALTER TABLE "User" ADD CONSTRAINT "User_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Client" ADD CONSTRAINT "Client_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Website" ADD CONSTRAINT "Website_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "Client"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ModuleState" ADD CONSTRAINT "ModuleState_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "VersionLogEntry" ADD CONSTRAINT "VersionLogEntry_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ArgusInsight" ADD CONSTRAINT "ArgusInsight_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AutomationRun" ADD CONSTRAINT "AutomationRun_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

