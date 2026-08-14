-- Client-login Stage 3a: the ClientUserInvite table. An operator invites a user AGAINST AN EXISTING Client
-- (clientId), via a single-use, expiring, hash-stored token (mirrors the host-agent enrollment token: the
-- token is returned once and never stored, only its SHA-256 hash). Consuming it (set-password) creates a
-- role='client' User bound to that same clientId via user.create ONLY -- it can NEVER create a Client or Org.
-- PURELY ADDITIVE / EXPAND-ONLY: one new table, no existing column/row/enum touched. disabledAt/tokenVersion
-- and the User.clientId FK + role<=>clientId CHECK already exist (migration 0055).

-- CreateTable
CREATE TABLE "ClientUserInvite" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "role" TEXT NOT NULL DEFAULT 'client',
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "usedAt" TIMESTAMP(3),
    "usedByUserId" TEXT,
    "createdBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ClientUserInvite_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ClientUserInvite_tokenHash_key" ON "ClientUserInvite"("tokenHash");
CREATE INDEX "ClientUserInvite_orgId_idx" ON "ClientUserInvite"("orgId");
CREATE INDEX "ClientUserInvite_orgId_clientId_idx" ON "ClientUserInvite"("orgId", "clientId");
CREATE INDEX "ClientUserInvite_email_idx" ON "ClientUserInvite"("email");

-- AddForeignKey: the invite is bound to an EXISTING Client in the operator's org. ON DELETE CASCADE -- an
-- invite dies with its org/client. (A User created FROM an invite is protected separately: User.clientId is
-- ON DELETE RESTRICT, so a client with any user cannot be deleted out from under it -- migration 0055.)
ALTER TABLE "ClientUserInvite" ADD CONSTRAINT "ClientUserInvite_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ClientUserInvite" ADD CONSTRAINT "ClientUserInvite_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "Client"("id") ON DELETE CASCADE ON UPDATE CASCADE;
