-- AlterEnum
BEGIN;
CREATE TYPE "InitiativeStatus_new" AS ENUM ('pending', 'approved', 'executing', 'done', 'dismissed');
ALTER TABLE "public"."Initiative" ALTER COLUMN "status" DROP DEFAULT;
ALTER TABLE "Initiative" ALTER COLUMN "status" TYPE "InitiativeStatus_new" USING (CASE WHEN "status"::text = 'executed' THEN 'done' ELSE "status"::text END::"InitiativeStatus_new");
ALTER TYPE "InitiativeStatus" RENAME TO "InitiativeStatus_old";
ALTER TYPE "InitiativeStatus_new" RENAME TO "InitiativeStatus";
DROP TYPE "public"."InitiativeStatus_old";
ALTER TABLE "Initiative" ALTER COLUMN "status" SET DEFAULT 'pending';
COMMIT;

-- AlterTable
ALTER TABLE "Initiative" ADD COLUMN     "rationale" TEXT,
ADD COLUMN     "severity" "Severity" NOT NULL DEFAULT 'medium',
ADD COLUMN     "sourceAgent" TEXT;

-- AlterTable
ALTER TABLE "Insight" ADD COLUMN     "eventId" TEXT;

-- AlterTable
ALTER TABLE "Site" ADD COLUMN     "label" TEXT;

-- AddForeignKey
ALTER TABLE "Insight" ADD CONSTRAINT "Insight_eventId_fkey" FOREIGN KEY ("eventId") REFERENCES "Event"("id") ON DELETE SET NULL ON UPDATE CASCADE;

