-- The unified forensic chain-of-custody: ONE per-scope, tamper-evident, append-only custody record over
-- the existing validated evidence, folding in the phishing custody events so there is not a second
-- custody mechanism. Each entry records what was collected, by which capability, when, how, the source
-- it traces to, and the prior-hash link, so the chain verifies end to end and breaks at the exact
-- altered item. Only validated evidence and real authorized custody events enter; it is a custody
-- record, not a legal attestation.
CREATE TABLE "ForensicCustodyEvent" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "scopeKey" TEXT NOT NULL,
    "seq" INTEGER NOT NULL,
    "source" TEXT NOT NULL,
    "refId" TEXT NOT NULL,
    "backingRef" TEXT NOT NULL,
    "entryType" TEXT NOT NULL,
    "collectedBy" TEXT NOT NULL,
    "method" TEXT NOT NULL,
    "collectedAt" TIMESTAMP(3) NOT NULL,
    "contentHash" TEXT NOT NULL,
    "chainHash" TEXT NOT NULL,
    "recordedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ForensicCustodyEvent_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "ForensicCustodyEvent_orgId_scopeKey_contentHash_key" ON "ForensicCustodyEvent"("orgId", "scopeKey", "contentHash");
CREATE INDEX "ForensicCustodyEvent_orgId_scopeKey_seq_idx" ON "ForensicCustodyEvent"("orgId", "scopeKey", "seq");
