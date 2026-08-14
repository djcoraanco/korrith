-- Continuous validation: honest freshness for a proven finding.
-- reValidatedAt is the recency of the proof (the last gated re-validation that re-confirmed it).
-- validatedAt stays the FIRST proof, so the assurance ledger's "first validated" remains truthful.
-- A proven finding whose recency is older than the freshness window reads STALE, never assumed still-true.
ALTER TABLE "Insight" ADD COLUMN "reValidatedAt" TIMESTAMP(3);
