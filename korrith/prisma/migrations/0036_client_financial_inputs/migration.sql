-- AlterTable: operator-provided business-impact inputs for the bounded financial-exposure overlay.
-- NULL means the operator has not supplied the figure (the overlay reads honest-unavailable). These
-- never move the Layer-1 posture score.
ALTER TABLE "Client" ADD COLUMN     "assetValueUsd" INTEGER,
ADD COLUMN     "annualRevenueUsd" INTEGER,
ADD COLUMN     "sensitiveRecordCount" INTEGER;
