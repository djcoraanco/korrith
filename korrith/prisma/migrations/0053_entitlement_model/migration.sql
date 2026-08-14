-- Entitlement model (foundational, greenfield): the plan / subscription state on a Client (the subscribing
-- entity per the tenancy model -- one operator org, many clients) and the per-user first-login-after-
-- activation marker on User. PURELY ADDITIVE, EXPAND-ONLY: two new enums, four new columns on Client and
-- one on User, all nullable or defaulted so existing rows need no backfill. No column is dropped, renamed,
-- or retyped and no existing enum is altered. NOTHING enforces gating on these yet -- this stage lands the
-- data model only; the journey gate that reads them ships in a later stage.
--
-- The Korrith owner/estate account is ungated BY CONSTRUCTION in code (the estate has no Client row, so it
-- carries no plan) and is deliberately NOT representable here. `plan` is nullable with no default so a
-- client with no plan reads honest-pre-subscription, never silently the lowest tier. `subscriptionStatus`
-- defaults to `inactive` (unpaid is not access).

-- CreateEnum
CREATE TYPE "PlanTier" AS ENUM ('essentials', 'professional', 'enterprise', 'sovereign', 'mssp');

-- CreateEnum
CREATE TYPE "SubscriptionStatus" AS ENUM ('inactive', 'trialing', 'active');

-- AlterTable
ALTER TABLE "Client" ADD COLUMN     "plan" "PlanTier",
ADD COLUMN     "subscriptionStatus" "SubscriptionStatus" NOT NULL DEFAULT 'inactive',
ADD COLUMN     "subscriptionActivatedAt" TIMESTAMP(3),
ADD COLUMN     "devAssistant" BOOLEAN NOT NULL DEFAULT false;

-- AlterTable
ALTER TABLE "User" ADD COLUMN     "onboardedAt" TIMESTAMP(3);
