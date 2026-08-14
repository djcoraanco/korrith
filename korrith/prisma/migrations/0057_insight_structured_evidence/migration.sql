-- Finding-detail S4 Stage 0 (structured evidence persistence, inert).
-- Additive, nullable, expand-only. Mirrors the existing resolutionEvidence /
-- validationEvidence Json? columns. No existing row is touched: every current
-- finding keeps evidence = NULL. The detail extractors keep text-parsing until a
-- reader writes this and an extractor reads it (later S4 stages).

-- AlterTable
ALTER TABLE "Insight" ADD COLUMN "evidence" JSONB;
