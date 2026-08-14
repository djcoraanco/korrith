import { PrismaClient } from "@prisma/client";

import { isCapabilityAborted, CapabilityAbortedError } from "@/lib/sweep-abort";

// The write operations the guard blocks once a capability has timed out. Reads are always allowed.
const WRITE_OPS = new Set([
  "create", "createMany", "createManyAndReturn", "update", "updateMany", "upsert", "delete", "deleteMany",
]);

// Build the Prisma client with the WRITE-GUARD extension: a timed-out (aborted) capability must NOT persist
// its late result, so once its abort signal is set, ANY model write it attempts is refused. This is the
// authoritative guarantee that the honest-incomplete label and the stored data can never disagree, for any
// model, even when the underlying work could not be killed instantly. Outside a capability context the guard
// is inert (no ambient signal), so the orchestrator, API routes and normally-completing capabilities write
// exactly as before. Raw queries ($queryRaw/$executeRaw) are not model operations and are not intercepted;
// they are only used by the orchestrator (the sweep lock), never inside a capability.
function makeClient() {
  const base = new PrismaClient({
    log: process.env.NODE_ENV === "development" ? ["error", "warn"] : ["error"],
  });
  return base.$extends({
    query: {
      $allModels: {
        async $allOperations({ operation, args, query }) {
          if (WRITE_OPS.has(operation) && isCapabilityAborted()) {
            throw new CapabilityAbortedError();
          }
          return query(args);
        },
      },
    },
  });
}

export type AppPrismaClient = ReturnType<typeof makeClient>;

// Single Prisma instance reused across hot reloads in development so we do not
// exhaust the shared Postgres connection pool.
const globalForPrisma = globalThis as unknown as {
  prisma: AppPrismaClient | undefined;
};

export const prisma = globalForPrisma.prisma ?? makeClient();

if (process.env.NODE_ENV !== "production") {
  globalForPrisma.prisma = prisma;
}

