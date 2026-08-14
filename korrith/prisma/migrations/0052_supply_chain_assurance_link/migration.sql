-- SupplyChainAssuranceLink (Phase 5.3): a link in a supply chain whose posture is independently verifiable.
-- Named distinctly from the existing "supply-chain" Magecart monitor (an unrelated capability). PURELY
-- ADDITIVE: a new table only. No existing table changes shape, no column is removed, no enum is altered, and
-- no existing reader touches it (the composition module ships alongside but is wired to no surface yet).
-- Verification and freshness are derive-on-read (nothing here caches a verdict or a freshness): the row records
-- the link and, for an external link, the supplier's shared attestation + the pinned key to re-verify offline.

-- CreateTable
CREATE TABLE "SupplyChainAssuranceLink" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT,
    "label" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "linkedClientId" TEXT,
    "sharedAttestation" JSONB,
    "expectedPublicKeyId" TEXT,
    "addedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SupplyChainAssuranceLink_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "SupplyChainAssuranceLink_orgId_clientId_idx" ON "SupplyChainAssuranceLink"("orgId", "clientId");
