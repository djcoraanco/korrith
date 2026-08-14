-- The post-quantum migration assurance loop (2.3): the vulnerable-crypto subset routed to the
-- remediation partner, then re-proven fixed. The assurance-loop discipline applied to crypto: a
-- migration item closes (status migrated) ONLY on a real re-proof that the asset's domain now reads a
-- PQC-safe primitive in the live inventory (reproofEventId is the real reading), NEVER on the handoff or
-- a partner claim. The ledger shows migration progress over time. It moves no score.
CREATE TABLE "PqcMigrationItem" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "domain" TEXT NOT NULL,
    "assetRef" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL,
    "statusAtRouting" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'routed',
    "handoffRef" TEXT NOT NULL,
    "routedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "reprovenAt" TIMESTAMP(3),
    "reproofAlgorithm" TEXT,
    "reproofEventId" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PqcMigrationItem_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "PqcMigrationItem_orgId_scopeKey_assetRef_key" ON "PqcMigrationItem"("orgId", "scopeKey", "assetRef");
CREATE INDEX "PqcMigrationItem_orgId_scopeKey_idx" ON "PqcMigrationItem"("orgId", "scopeKey");
