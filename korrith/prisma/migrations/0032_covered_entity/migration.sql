-- Client.coveredEntity: CIRCIA covered-entity (critical-infrastructure sector) applicability. NULL =
-- honest-unknown until set; drives the CIRCIA / EO incident-reporting readiness lens (no score impact).
ALTER TABLE "Client" ADD COLUMN "coveredEntity" BOOLEAN;
