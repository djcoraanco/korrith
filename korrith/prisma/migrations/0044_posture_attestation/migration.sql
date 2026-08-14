-- Verifiable posture attestation: a per-org Ed25519 signing key (asymmetric, so a third party verifies
-- with the public key alone), and a signed attestation object stating only ledger-backed validated
-- state for a scope, anchored to the forensic custody chain. Post-quantum (ML-DSA) signing is not
-- available in this runtime, so the attestation is classically signed with an honest PQ-pending note.
CREATE TABLE "AttestationKey" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL,
    "postQuantum" BOOLEAN NOT NULL DEFAULT false,
    "publicKey" TEXT NOT NULL,
    "privateKey" TEXT NOT NULL,
    "publicKeyId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AttestationKey_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "AttestationKey_orgId_key" ON "AttestationKey"("orgId");

CREATE TABLE "Attestation" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "scopeLabel" TEXT NOT NULL,
    "issuedAt" TIMESTAMP(3) NOT NULL,
    "contentHash" TEXT NOT NULL,
    "custodyHead" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL,
    "postQuantum" BOOLEAN NOT NULL DEFAULT false,
    "signature" TEXT NOT NULL,
    "publicKey" TEXT NOT NULL,
    "publicKeyId" TEXT NOT NULL,
    "body" JSONB NOT NULL,
    "empty" BOOLEAN NOT NULL DEFAULT false,
    "status" TEXT NOT NULL DEFAULT 'active',
    "expiresAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "revokedReason" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Attestation_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "Attestation_orgId_scopeKey_idx" ON "Attestation"("orgId", "scopeKey");
