#!/bin/sh
set -eu

# Apply any pending database migrations BEFORE the server accepts traffic, and
# fail the boot LOUD on a genuine migration failure -- a server must never serve
# a missing or broken schema (that is what took /trust-center + the report routes
# down when a migration silently did not apply). A merely slow-to-start database
# is tolerated by a bounded reachability probe; a real migration error is not.
# The Prisma CLI runs from the full toolchain in ./migrator so all of its
# transitive dependencies resolve; the schema is read from the slim app tree.
if [ -n "${DATABASE_URL:-}" ]; then
  # 1) Bounded DB-reachability probe. The probe runs inside an `until` CONDITION,
  #    so `set -e` does NOT abort on a failed attempt -- a database that is merely
  #    not up yet (P1001-class) is retried, never treated as a migration failure.
  #    30 attempts x 2s = a 60s cold-start window.
  attempt=1
  max_attempts=30
  sleep_secs=2
  until NODE_PATH=migrator/node_modules node -e "const { PrismaClient } = require('@prisma/client'); new PrismaClient().\$queryRawUnsafe('SELECT 1').then(() => process.exit(0)).catch(() => process.exit(1));"; do
    if [ "$attempt" -ge "$max_attempts" ]; then
      echo "FATAL: database unreachable after $max_attempts attempts; aborting boot." >&2
      exit 1
    fi
    echo "Database not ready (attempt $attempt/$max_attempts); retrying in ${sleep_secs}s..."
    attempt=$((attempt + 1))
    sleep "$sleep_secs"
  done

  # 2) Apply migrations ONCE, UNGUARDED. Any genuine failure (P3009 failed
  #    migration, P3018, a SQL error) exits non-zero and, under `set -e`, ABORTS
  #    the boot: the server is never started against a broken or missing schema.
  #    No `|| echo` -- a real failure must surface, not be swallowed.
  echo "Applying database migrations..."
  node migrator/node_modules/prisma/build/index.js migrate deploy --schema=./prisma/schema.prisma
  echo "Migrations applied and current."

  # Idempotently create the operator org and owner user from the SEED_* env vars.
  # Seeding stays BEST-EFFORT BY DESIGN: it only creates records that do not
  # exist and must never block the boot, so its failure is intentionally tolerated.
  echo "Seeding operator org and owner if needed..."
  NODE_PATH=migrator/node_modules node prisma/seed.cjs || echo "Seed step skipped."
fi

exec "$@"
