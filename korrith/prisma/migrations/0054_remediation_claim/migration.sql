-- Proof-of-remediation claim: a bounded record that ONE specific exposure was FOUND on a stated date and
-- PROVEN-CLOSED on a stated date by a REAL re-validation. Mirrors NonExposureClaim (the bounded-claim
-- template) plus foundAt + reValidationEventId + reValidatedAt. PURELY ADDITIVE, EXPAND-ONLY: a new table
-- only. No existing table changes shape, no column is dropped/renamed/retyped, and no enum is altered
-- (Attestation.kind is a String column; the new "client-remediation"/"estate-remediation-portfolio" kinds
-- are values, not a schema change). Signed and custody-anchored through the existing attestation
-- infrastructure (no parallel signer). Nothing reads this table yet at Stage 1.

-- CreateTable
CREATE TABLE "RemediationClaim" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "exposure" TEXT NOT NULL,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT NOT NULL,
    "foundAt" TIMESTAMP(3) NOT NULL,
    "reValidationEventId" TEXT NOT NULL,
    "reValidatedAt" TIMESTAMP(3) NOT NULL,
    "proofHash" TEXT NOT NULL,
    "custodyRef" TEXT,
    "attestationId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RemediationClaim_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "RemediationClaim_orgId_scopeKey_findingId_reValidationEventId_key" ON "RemediationClaim"("orgId", "scopeKey", "findingId", "reValidationEventId");

-- CreateIndex
CREATE INDEX "RemediationClaim_orgId_scopeKey_idx" ON "RemediationClaim"("orgId", "scopeKey");
