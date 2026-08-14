-- Client-login S3c -- reserve the external-identity seam (additive, nullable, expand-only, INERT).
-- A future federated/SSO or client-certificate login carries the IdP's OPAQUE SUBJECT here; a password
-- user leaves it NULL. HARD LINE: opaque IdP-subject reference ONLY, NEVER a raw government ID / national
-- ID / SSN-equivalent. Nothing reads or writes it in S3c. Reserved now so the SSO stage never reshapes a
-- live User table (same logic as the disabledAt/tokenVersion revocation primitives).

-- AlterTable
ALTER TABLE "User" ADD COLUMN "externalId" TEXT;
