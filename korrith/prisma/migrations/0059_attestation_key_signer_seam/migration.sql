-- Client-login/attestation V1: move the signing key off the app DB to a Tailscale-only signing host.
-- EXPAND-ONLY (non-destructive):
--   * relax orgId uniqueness  -> the inert rotation seam (multiple keys per org representable)
--   * privateKey NULLABLE     -> the private key leaves the DB; the value is nulled by the Part-2 data migration
--   * add retiredAt           -> null = the single active key (rotation marker; machinery deferred)
-- The existing key row is untouched here: its private key value remains until the Part-2 cutover verifies the
-- signing host produces byte-identical signatures. This migration alone leaves the system able to sign.
-- Statements are idempotent (IF [NOT] EXISTS) so a partial apply can be safely re-run.

-- 1) the inert rotation marker (column FIRST, so the index below can reference it)
ALTER TABLE "AttestationKey" ADD COLUMN IF NOT EXISTS "retiredAt" TIMESTAMP(3);

-- 2) private key becomes optional (nulled later, off-DB from now on)
ALTER TABLE "AttestationKey" ALTER COLUMN "privateKey" DROP NOT NULL;

-- 3) relax uniqueness (drop the unique index; add a plain lookup index for the active-key read)
DROP INDEX IF EXISTS "AttestationKey_orgId_key";
CREATE INDEX IF NOT EXISTS "AttestationKey_orgId_retiredAt_idx" ON "AttestationKey"("orgId", "retiredAt");
