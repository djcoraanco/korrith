-- Attestation lifecycle (1.3): an honest freshness derived from the recency of the validations behind
-- the attestation (a stale attestation reads stale, never silently assumed current), and the link to
-- the attestation that supersedes it when it is refreshed on a cadence. Expiry and revocation reuse the
-- existing columns (expiresAt, status, revokedAt, revokedReason).
ALTER TABLE "Attestation" ADD COLUMN "freshness" TEXT;
ALTER TABLE "Attestation" ADD COLUMN "freshnessAsOf" TIMESTAMP(3);
ALTER TABLE "Attestation" ADD COLUMN "supersededById" TEXT;
