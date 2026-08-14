-- Autonomic safety governor: per-engagement limits and anomaly-halt, enforced inside the one gate
-- (canRunActiveTest). All null = unlimited (the gate behaves exactly as before). The governor can only
-- RESTRICT: a cap or a halt only denies more, it never grants authorization.
--   maxActions     - total authorized actions cap for the engagement (a blast-radius ceiling)
--   maxTargets     - distinct targets the engagement may touch (blast radius)
--   maxConcurrency - authorized actions allowed to start within a short rolling window (a rate ceiling)
--   haltedAt/Reason - an anomaly-halt: every action under the engagement is denied until re-authorized
ALTER TABLE "ActiveTestAuthorization" ADD COLUMN "maxActions" INTEGER;
ALTER TABLE "ActiveTestAuthorization" ADD COLUMN "maxTargets" INTEGER;
ALTER TABLE "ActiveTestAuthorization" ADD COLUMN "maxConcurrency" INTEGER;
ALTER TABLE "ActiveTestAuthorization" ADD COLUMN "haltedAt" TIMESTAMP(3);
ALTER TABLE "ActiveTestAuthorization" ADD COLUMN "haltedReason" TEXT;
