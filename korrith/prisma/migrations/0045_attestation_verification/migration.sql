-- A transparency log of attestation verifications run through the ledger-backed verification service.
-- The offline (no-account) signature verification writes nothing; this records only the service-side
-- ledger cross-checks so a holder can see their attestation was verified. No PII.
CREATE TABLE "AttestationVerification" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "attestationId" TEXT NOT NULL,
    "result" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "context" TEXT,
    "verifiedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AttestationVerification_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "AttestationVerification_orgId_attestationId_idx" ON "AttestationVerification"("orgId", "attestationId");
