// Event retention. Keeps raw events for a window (default 90 days), rolls older
// ones into daily summary rows (one per org, day, source, type, severity), and
// prunes the originals. Run as a Coolify scheduled task, for example daily:
//
//   NODE_PATH=migrator/node_modules node scripts/retention.mjs
//
// Env: DATABASE_URL (required); EVENT_RETENTION_DAYS (default 90).
//
// The rollup and prune run in one transaction so counts are never lost. The
// aggregation and delete happen in SQL, so memory stays flat regardless of how
// many events have accumulated.

import { Prisma, PrismaClient } from "@prisma/client";

const DAYS = Number(process.env.EVENT_RETENTION_DAYS || 90);

async function main() {
  if (!process.env.DATABASE_URL) {
    console.error("DATABASE_URL is required.");
    process.exit(1);
  }
  const cutoff = new Date(Date.now() - DAYS * 86400000);
  const prisma = new PrismaClient();
  try {
    const { rolled, pruned } = await prisma.$transaction(async (tx) => {
      const rolled = await tx.$executeRaw`
        INSERT INTO "EventSummary" (id, "orgId", day, source, type, severity, count)
        SELECT gen_random_uuid()::text,
               "orgId",
               date_trunc('day', "createdAt") AS day,
               source,
               type,
               severity,
               count(*)::int
        FROM "Event"
        WHERE "createdAt" < ${cutoff}
        GROUP BY "orgId", date_trunc('day', "createdAt"), source, type, severity
        ON CONFLICT ("orgId", day, source, type, severity)
        DO UPDATE SET count = "EventSummary".count + EXCLUDED.count;
      `;
      const pruned = await tx.$executeRaw(
        Prisma.sql`DELETE FROM "Event" WHERE "createdAt" < ${cutoff}`
      );
      return { rolled, pruned };
    });
    console.log(
      `Retention: rolled ${rolled} summary rows, pruned ${pruned} events older than ${DAYS} days.`
    );
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((e) => {
  console.error(`Retention failed: ${e && e.message ? e.message : e}`);
  process.exit(1);
});
