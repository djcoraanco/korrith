-- AlterTable
ALTER TABLE "Initiative" ADD COLUMN     "derivedFrom" TEXT[] DEFAULT ARRAY[]::TEXT[];

-- AlterTable
ALTER TABLE "Insight" ADD COLUMN     "derivedFrom" TEXT[] DEFAULT ARRAY[]::TEXT[];

