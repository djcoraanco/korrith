-- Remediation retest on demand: record the last operator-triggered retest of a finding.
-- lastRetestAt is when the finding was last retested on demand; lastRetestOutcome is the honest
-- result of that retest (closed / still-present / scan-unavailable / re-validated / unconfirmed).
-- A finding still closes only through the real verify loop (resolutionEvidence.verifyingScanEventId),
-- never on the retest request itself; these columns are provenance, not a close signal.
ALTER TABLE "Insight" ADD COLUMN "lastRetestAt" TIMESTAMP(3);
ALTER TABLE "Insight" ADD COLUMN "lastRetestOutcome" TEXT;
