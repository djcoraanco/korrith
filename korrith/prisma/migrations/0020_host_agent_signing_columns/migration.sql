-- Two-party scope-authorization signing: the client signing-link, client e-signature provenance,
-- and estate countersignature / rejection columns. The status default moves to 'draft' (awaiting
-- the client's signature) and acknowledgedBy defaults to '' (the client name is mirrored from the
-- e-signature, not entered by the operator).
ALTER TABLE "HostAgentAuthorization" ADD COLUMN     "clientSignMeta" JSONB,
ADD COLUMN     "clientSignedAt" TIMESTAMP(3),
ADD COLUMN     "clientSignedBy" TEXT,
ADD COLUMN     "clientSignedTitle" TEXT,
ADD COLUMN     "countersignedAt" TIMESTAMP(3),
ADD COLUMN     "countersignedBy" TEXT,
ADD COLUMN     "rejectedAt" TIMESTAMP(3),
ADD COLUMN     "rejectedReason" TEXT,
ADD COLUMN     "signLinkExpiresAt" TIMESTAMP(3),
ADD COLUMN     "signLinkIssuedAt" TIMESTAMP(3),
ADD COLUMN     "signLinkTokenHash" TEXT,
ALTER COLUMN "acknowledgedBy" SET DEFAULT '',
ALTER COLUMN "status" SET DEFAULT 'draft';

CREATE UNIQUE INDEX "HostAgentAuthorization_signLinkTokenHash_key" ON "HostAgentAuthorization"("signLinkTokenHash");
