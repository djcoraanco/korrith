-- CreateTable
CREATE TABLE "AssuranceEvidenceEvent" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "seq" INTEGER NOT NULL,
    "eventType" TEXT NOT NULL,
    "refId" TEXT NOT NULL,
    "phase" TEXT NOT NULL,
    "contentHash" TEXT NOT NULL,
    "chainHash" TEXT NOT NULL,
    "recordedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AssuranceEvidenceEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AssuranceChainHead" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "headHash" TEXT NOT NULL,
    "eventCount" INTEGER NOT NULL DEFAULT 0,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "AssuranceChainHead_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "AssuranceEvidenceEvent_orgId_scopeKey_eventType_refId_conten_key" ON "AssuranceEvidenceEvent"("orgId", "scopeKey", "eventType", "refId", "contentHash");

-- CreateIndex
CREATE INDEX "AssuranceEvidenceEvent_orgId_scopeKey_seq_idx" ON "AssuranceEvidenceEvent"("orgId", "scopeKey", "seq");

-- CreateIndex
CREATE UNIQUE INDEX "AssuranceChainHead_orgId_scopeKey_key" ON "AssuranceChainHead"("orgId", "scopeKey");
