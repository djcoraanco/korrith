-- CreateTable
CREATE TABLE "EventSummary" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "day" TIMESTAMP(3) NOT NULL,
    "source" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "severity" "Severity" NOT NULL DEFAULT 'info',
    "count" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "EventSummary_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "EventSummary_orgId_day_idx" ON "EventSummary"("orgId", "day");

-- CreateIndex
CREATE UNIQUE INDEX "EventSummary_orgId_day_source_type_severity_key" ON "EventSummary"("orgId", "day", "source", "type", "severity");

-- CreateIndex
CREATE INDEX "Initiative_insightId_idx" ON "Initiative"("insightId");

-- CreateIndex
CREATE INDEX "Insight_eventId_idx" ON "Insight"("eventId");

-- CreateIndex
CREATE INDEX "Site_assetId_idx" ON "Site"("assetId");

-- AddForeignKey
ALTER TABLE "EventSummary" ADD CONSTRAINT "EventSummary_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Org"("id") ON DELETE CASCADE ON UPDATE CASCADE;

