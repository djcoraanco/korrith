# test/ — Korrith gate harness

Reconstructed test directory. The canonical `test/` was never part of the
prod-runtime recovery; this rebuilds the harness structure that `scripts/gate.mjs`
expects. Reverse-engineered from `gate.mjs`, not restored from the original.

## How the gate runs tests

`npm run gate` (`scripts/gate.mjs`) has three stages:

1. **Build** — `npm run build` (prisma generate + next build), the exact prod build.
2. **Unit/integration suite** — every `test/*.test.mts`, discovered and sorted, each
   run as its own process: `npx tsx test/<name>.test.mts`. There is **no shared
   runner or registration** — the entire contract is **exit 0 = pass, non-zero =
   fail**. Each file is self-contained, connects to the DB via Prisma using
   `DATABASE_URL` from `.env.test`, and prints its own results.
3. **Smoke + parity** — the gate copies static/public into `.next/standalone`, starts
   `node .next/standalone/server.js`, waits for `/api/auth/csrf`, then runs each of
   `test/smoke.mjs`, `test/pptx-parity.mjs`, `test/pdf-parity.mjs`,
   `test/one-pager-parity.mjs` with `node`, passing `SMOKE_BASE_URL`. Non-zero fails
   the gate.

## Conventions

- **`test/smoke.mjs`** — plain ESM run by `node`. Hits the already-running server at
  `SMOKE_BASE_URL`; uses `SMOKE_EMAIL` / `SMOKE_PASSWORD` (and `SMOKE_CLIENT_ID`) from
  `.env.test`. Must not start its own server. Exit 0/non-zero.
- **`test/*.test.mts`** — TypeScript, run by `tsx`. DB-backed. Exit 0/non-zero.
- **`test/*-parity.mjs`** — plain ESM run by `node` against `SMOKE_BASE_URL`.

## Reconstruction status

- `smoke.mjs` — reconstructed and green.
- `*.test.mts` phase tests and `*-parity.mjs` — NOT yet reconstructed (pending the
  reference docs describing what each phase test had to prove).
