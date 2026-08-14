-- Authorized phishing AWARENESS simulation (consent-first, safe-by-construction). It MEASURES
-- awareness and DELIVERS training; it NEVER harvests credentials. Metrics are AGGREGATE only (no named
-- individual, no email, no submitted value is ever stored). A tamper-evident forensic custody chain
-- records each event with content + chain hashes carrying no PII and no submitted value.
CREATE TABLE "PhishingSimulation" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "clientId" TEXT,
    "authorizationId" TEXT,
    "recipientScope" TEXT NOT NULL,
    "recipientCount" INTEGER NOT NULL DEFAULT 0,
    "awarenessConsentBy" TEXT,
    "awarenessConsentVersion" TEXT,
    "awarenessConsentHash" TEXT,
    "awarenessConsentAt" TIMESTAMP(3),
    "status" TEXT NOT NULL DEFAULT 'configured',
    "sentCount" INTEGER NOT NULL DEFAULT 0,
    "deliveredCount" INTEGER NOT NULL DEFAULT 0,
    "openedCount" INTEGER NOT NULL DEFAULT 0,
    "clickedCount" INTEGER NOT NULL DEFAULT 0,
    "formSubmittedCount" INTEGER NOT NULL DEFAULT 0,
    "trainingCompletedCount" INTEGER NOT NULL DEFAULT 0,
    "custodyHead" TEXT,
    "custodyCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "PhishingSimulation_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "PhishingSimulation_orgId_idx" ON "PhishingSimulation"("orgId");

CREATE TABLE "PhishingCustodyEvent" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "simulationId" TEXT NOT NULL,
    "seq" INTEGER NOT NULL,
    "eventType" TEXT NOT NULL,
    "contentHash" TEXT NOT NULL,
    "chainHash" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PhishingCustodyEvent_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "PhishingCustodyEvent_orgId_simulationId_idx" ON "PhishingCustodyEvent"("orgId", "simulationId");
CREATE UNIQUE INDEX "PhishingCustodyEvent_orgId_simulationId_seq_key" ON "PhishingCustodyEvent"("orgId", "simulationId", "seq");

ALTER TABLE "PhishingSimulation" ADD CONSTRAINT "PhishingSimulation_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "PhishingCustodyEvent" ADD CONSTRAINT "PhishingCustodyEvent_simulationId_fkey" FOREIGN KEY ("simulationId") REFERENCES "PhishingSimulation"("id") ON DELETE CASCADE ON UPDATE CASCADE;
