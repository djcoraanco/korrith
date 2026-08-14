#!/bin/sh
set -e

# Apply any pending database migrations before the server accepts traffic.
# Safe to run on every boot: migrate deploy only applies migrations not yet run.
# The Prisma CLI runs from the full toolchain in ./migrator so all of its
# transitive dependencies resolve; the schema is read from the slim app tree.
if [ -n "$DATABASE_URL" ]; then
  echo "Applying database migrations..."
  node migrator/node_modules/prisma/build/index.js migrate deploy --schema=./prisma/schema.prisma || echo "Migration step skipped or already current."

  # Idempotently create the operator org and owner user from the SEED_* env
  # vars. Runs with the full Prisma toolchain in ./migrator so @prisma/client
  # and bcryptjs resolve. The script only creates records that do not exist and
  # always exits 0, so it never blocks the boot.
  echo "Seeding operator org and owner if needed..."
  NODE_PATH=migrator/node_modules node prisma/seed.cjs || echo "Seed step skipped."
fi

exec "$@"
