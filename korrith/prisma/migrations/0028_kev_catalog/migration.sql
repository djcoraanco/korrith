-- CreateTable
CREATE TABLE "KevEntry" (
    "id" TEXT NOT NULL,
    "cveId" TEXT NOT NULL,
    "vendorProject" TEXT NOT NULL,
    "product" TEXT NOT NULL,
    "vulnerabilityName" TEXT NOT NULL,
    "dateAdded" TIMESTAMP(3) NOT NULL,
    "dueDate" TIMESTAMP(3),
    "requiredAction" TEXT NOT NULL,
    "knownRansomwareUse" BOOLEAN NOT NULL DEFAULT false,
    "fetchedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "KevEntry_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "KevFetchRun" (
    "id" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "itemCount" INTEGER NOT NULL DEFAULT 0,
    "error" TEXT,
    "ranAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "KevFetchRun_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "KevEntry_cveId_key" ON "KevEntry"("cveId");

-- CreateIndex
CREATE INDEX "KevEntry_cveId_idx" ON "KevEntry"("cveId");

-- CreateIndex
CREATE INDEX "KevEntry_dueDate_idx" ON "KevEntry"("dueDate");

-- CreateIndex
CREATE INDEX "KevFetchRun_ranAt_idx" ON "KevFetchRun"("ranAt");
