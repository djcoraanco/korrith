// Records a BackupRun row so the dashboard Backups cell can surface the last
// backup time and the last successful restore-test. Best effort: a recording
// failure must not fail the backup itself.

export async function recordRun({ kind, status, location, sizeBytes, durationMs, detail }) {
  try {
    const { PrismaClient } = await import("@prisma/client");
    const prisma = new PrismaClient();
    try {
      await prisma.backupRun.create({
        data: {
          kind,
          status,
          location: location ?? null,
          sizeBytes: sizeBytes != null ? BigInt(sizeBytes) : null,
          durationMs: durationMs ?? null,
          detail: detail ?? null,
        },
      });
    } finally {
      await prisma.$disconnect();
    }
  } catch (e) {
    console.error(`Could not record BackupRun: ${e && e.message ? e.message : e}`);
  }
}
