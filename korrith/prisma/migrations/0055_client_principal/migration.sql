-- Client-login Stage 0: the client PRINCIPAL TYPE, additive and INERT. Introduces a third principal
-- alongside the operator (owner/admin/member, clientId NULL, the only principal that reaches the estate)
-- -- the CLIENT (role='client', clientId NOT NULL, later pinned to exactly its own client). Estate is not
-- a principal (it is the operator's top view; nobody logs in "as estate").
--
-- PURELY ADDITIVE / EXPAND-ONLY: one new enum value, three new nullable/defaulted columns on User, one FK,
-- one index, one CHECK constraint. No column is dropped, renamed, or retyped; no existing enum value is
-- removed. All current users are operators (role in owner|admin|member) with no clientId, so EVERY existing
-- row satisfies the new invariant with no backfill. NOTHING behaves differently: no client user exists, and
-- getActiveScope / the ...ForScope readers / the owner-estate exemption are UNCHANGED -- deriving scope
-- from the session clientId, and the authz hardening, are Stage 1.

-- AlterEnum: add the client principal role.
ALTER TYPE "UserRole" ADD VALUE 'client';

-- AlterTable: the client binding + the revocation primitives (added now, wired in Stage 3).
ALTER TABLE "User" ADD COLUMN     "clientId" TEXT,
ADD COLUMN     "disabledAt" TIMESTAMP(3),
ADD COLUMN     "tokenVersion" INTEGER NOT NULL DEFAULT 0;

-- CreateIndex
CREATE INDEX "User_clientId_idx" ON "User"("clientId");

-- AddForeignKey: a client user is bound to exactly one Client. onDelete Restrict -- a Client with any
-- client user cannot be deleted out from under it (SetNull would leave a role='client' row with a NULL
-- clientId, violating the invariant below; Restrict forbids the orphaning outright).
ALTER TABLE "User" ADD CONSTRAINT "User_clientId_fkey" FOREIGN KEY ("clientId") REFERENCES "Client"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- The HARD INVARIANT at the database: role='client' <=> clientId IS NOT NULL, and an operator
-- (owner|admin|member) NEVER carries a clientId. A client can never be represented as an operator, and an
-- operator can never carry a client binding -- so a client principal is structurally unable to present as
-- an operator, and the estate/owner exemption stays unreachable by a client. The role is compared as TEXT
-- (::text) so the freshly-added enum value 'client' is not referenced as an enum value in the same
-- transaction that added it (Postgres forbids using a new enum value in the transaction that created it).
ALTER TABLE "User" ADD CONSTRAINT "user_client_principal_ck" CHECK (
  ("role"::text = 'client' AND "clientId" IS NOT NULL) OR
  ("role"::text <> 'client' AND "clientId" IS NULL)
);
