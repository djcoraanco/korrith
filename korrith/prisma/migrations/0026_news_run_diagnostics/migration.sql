-- AlterTable: record the provider identity and honest diagnostics on each news fetch run.
ALTER TABLE "NewsFetchRun"
  ADD COLUMN "providerId" TEXT,
  ADD COLUMN "diagnostics" JSONB;
