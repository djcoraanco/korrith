-- CreateTable
CREATE TABLE "ImpersonationCandidateCache" (
    "candidate" TEXT NOT NULL,
    "signals" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "checkedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ImpersonationCandidateCache_pkey" PRIMARY KEY ("candidate")
);

-- CreateIndex
CREATE INDEX "ImpersonationCandidateCache_checkedAt_idx" ON "ImpersonationCandidateCache"("checkedAt");
