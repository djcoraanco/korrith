# Korrith

Korrith is a multi-tenant security operations platform that ingests signed host and application evidence, reasons over findings with a grounded intelligence layer (Argus), and provides prioritized, actionable remediation plans.

This repository contains:

- Next.js + TypeScript application (`korrith/src/`)
- Host agent code (Go) under `korrith/agent/`
- Prisma schema and seeds (`prisma/`)
- Diagnostic and test scripts (`scripts/`)

Quick start (developer):

1. Install dependencies:

```bash
npm install
```

2. Start the dev server (in `korrith/` workspace):

```bash
cd korrith
npm run dev
```

3. Run diagnostics (example):

```bash
npx ts-node scripts/checkGrounding.ts <ORG_ID>
```

Security notes:

- Do not commit secrets (API keys, private keys, PEMs). Use environment variables and GitHub Secrets.
- The `korrith/signing-host` service must be network-isolated.

See `docs/ANALISIS_LOTES_1-3.md` for a consolidated analysis.

# Korrith Platform

The product surface for Korrith: one modern, interactive dashboard that runs the
whole operation. Built per ARCHITECTURE.md, Phase 1.

Stack: Next.js (App Router) with TypeScript, Tailwind plus shadcn/ui, Prisma
against Postgres, Auth.js (NextAuth) with org membership, and an Argus
intelligence layer that calls the Anthropic API.

## What is in Phase 1

- Light and dark theme system built on CSS variable design tokens (single source
  of truth in `src/app/globals.css`, mapped through `tailwind.config.ts`). Every
  color comes from a token, including a five step chart palette. next-themes
  provides light, dark and system, with a toggle in the top bar.
- A clean UI shell that works in both themes: left sidebar module nav, top bar
  with org switcher, search, notifications, account menu and the theme toggle.
- Auth.js login and an Org model, so every page is authenticated and org scoped.
  Tenant scoping is applied on every query.
- The central module registry (`src/lib/modules/registry.ts`). All v1 modules are
  registered. Dashboard Home, Version Log and Argus are built fully. The rest are
  stubs that already follow the module contract.
- The Version Log: one shared write function, a full filterable timeline, a
  latest entries panel on Dashboard Home, and an authenticated API route so n8n
  and agents can post entries.
- The Argus console: a server route reads platform state, calls the Anthropic API
  and stores ranked insights as ArgusInsight records, shown on Dashboard Home and
  the Argus page.
- The Prisma schema with an initial migration, a seed for one operator org and one
  owner user, and a Dockerfile that serves on port 3000 for Coolify.

## Run it locally

1. Install dependencies:

   ```bash
   npm install
   ```

2. Copy the env template and fill it in:

   ```bash
   cp .env.example .env
   ```

   At minimum set `DATABASE_URL`, `AUTH_SECRET` (run `openssl rand -base64 32`),
   and `AUTH_URL=http://localhost:3000`. Set `ANTHROPIC_API_KEY` to use Argus.

3. Apply migrations and seed the operator org and owner user:

   ```bash
   npm run db:deploy
   npm run db:seed
   ```

4. Start the dev server:

   ```bash
   npm run dev
   ```

5. Open http://localhost:3000 and sign in with the seeded owner credentials
   (`SEED_OWNER_EMAIL` and `SEED_OWNER_PASSWORD` from your `.env`).

## Service API (for n8n and agents)

Both routes accept either a logged in operator session or the shared
`SERVICE_API_TOKEN` as a bearer token. Service callers name the target org in the
body. The org is always taken from the authorized caller, never trusted from the
payload, so a caller cannot write into another tenant.

Write a Version Log entry:

```bash
curl -X POST https://app.korrith.com/api/version-log \
  -H "Authorization: Bearer $SERVICE_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "orgId": "seed-operator-org",
    "scope": "module",
    "targetType": "module",
    "targetId": "automation",
    "targetLabel": "Automation",
    "changeType": "minor",
    "title": "Nightly sync completed",
    "description": "n8n finished the nightly client sync."
  }'
```

Trigger an Argus insight run:

```bash
curl -X POST https://app.korrith.com/api/argus/run \
  -H "Authorization: Bearer $SERVICE_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"orgId": "seed-operator-org"}'
```

## Deploy on Coolify

Coolify builds the repo with the included `Dockerfile` (standalone Next.js server
on port 3000). The container applies pending migrations on boot before serving.

Set the public domain to `app.korrith.com` and the port to `3000`.

### Environment variables to set in Coolify

| Variable                                                                           | Required                | Notes                                                                                                                       |
| ---------------------------------------------------------------------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`                                                                     | Yes                     | Connection string for the shared Postgres on Coolify.                                                                       |
| `AUTH_SECRET`                                                                      | Yes                     | Long random string. Generate with `openssl rand -base64 32`.                                                                |
| `AUTH_URL`                                                                         | Yes                     | `https://app.korrith.com`.                                                                                                  |
| `AUTH_TRUST_HOST`                                                                  | Yes                     | `true` (Coolify sits behind a reverse proxy).                                                                               |
| `ANTHROPIC_API_KEY`                                                                | Yes for Argus           | Anthropic API key used by the Argus server routine.                                                                         |
| `ARGUS_MODEL`                                                                      | No                      | Defaults to `claude-opus-4-8`.                                                                                              |
| `SERVICE_API_TOKEN`                                                                | Yes for n8n and agents  | Long random bearer token for the service API routes.                                                                        |
| `SEED_ORG_NAME`                                                                    | No                      | Used only by the seed. Defaults to `Korrith`.                                                                               |
| `SEED_OWNER_EMAIL`                                                                 | No                      | Used only by the seed. Defaults to `owner@korrith.com`.                                                                     |
| `SEED_OWNER_NAME`                                                                  | No                      | Used only by the seed. Defaults to `Korrith Owner`.                                                                         |
| `SEED_OWNER_PASSWORD`                                                              | No                      | Used only by the seed. Set a strong value before seeding.                                                                   |
| `HOSTINGER_API_TOKEN`                                                              | No                      | Hostinger VPS API token for resource gauges and the infra header. Unset shows placeholders.                                 |
| `PLATFORM_REGION`                                                                  | No                      | Shown in the top bar meta strip.                                                                                            |
| `BUILD_SHA`                                                                        | No                      | Fallback build label in the top bar. Coolify sets `SOURCE_COMMIT` at runtime to the deployed commit and the app prefers it. |
| `REDIS_HEALTH_URL`, `N8N_HEALTH_URL`, `COOLIFY_HEALTH_URL`, `TAILSCALE_HEALTH_URL` | No                      | Optional health-check URLs for the service status pills. Unset shows a placeholder pill.                                    |
| `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`                       | Yes for off-box backups | S3 compatible target for the backup scripts.                                                                                |
| `S3_REGION`, `S3_PREFIX`                                                           | No                      | Default `us-east-1` and `korrith/`.                                                                                         |
| `BACKUP_DIR`                                                                       | No                      | Local directory for dumps before upload. Default `/tmp/korrith-backups`.                                                    |

The container seeds itself on boot. After migrations run, the entrypoint runs
`prisma/seed.cjs`, which creates the operator org and the owner user from
`SEED_ORG_NAME`, `SEED_OWNER_NAME`, `SEED_OWNER_EMAIL` and `SEED_OWNER_PASSWORD`
only if they do not already exist. It uses plain node and the Prisma toolchain in
`migrator/`, needs no npm or tsx, and never fails the boot. Set
`SEED_OWNER_EMAIL` and `SEED_OWNER_PASSWORD` before the first deploy so the owner
is created; sign in with those credentials. The owner password is hashed with
bcryptjs, the same library the login route verifies with.

## Backups (off-box, with tested restores)

A scheduled Postgres backup foundation lives in `scripts/`. The runner image
ships `postgresql-client` (pg_dump and psql), so these run as Coolify scheduled
tasks. Run them with the Prisma client from `migrator/`:

```bash
# Daily: dump, gzip, upload off-box to S3, record the run.
NODE_PATH=migrator/node_modules node scripts/backup.mjs

# After backup: restore the latest dump into a throwaway scratch database,
# verify it has data, drop it, and record the restore-test.
NODE_PATH=migrator/node_modules node scripts/restore-test.mjs

# On demand: restore the latest dump into an explicit target (destructive).
NODE_PATH=migrator/node_modules node scripts/restore.mjs "postgresql://user:pass@host:5432/target"
```

Set `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY` and `S3_SECRET_KEY` to upload
off-box; without them the dump stays local. The dashboard Backups cell surfaces
the last backup time and the last successful restore-test from the `BackupRun`
table. Schedule `backup.mjs` then `restore-test.mjs` daily in Coolify.

## Argus engine and agents (the spine)

Every capability is an agent on the spine. Agents read the system of record,
write to the unified event layer, and raise insights that move through a
lifecycle (open, acknowledged, resolved). Argus proposes initiatives that a human
approves or dismisses, and every step is recorded in the immutable audit log.

Agents only run on cadence if something drives them. The app container serves
the site and does not run agents itself, so you must run one of the two drivers
below. Without a driver, agents never run: last run stays empty and next run
sits in the past on the agents page. Pick one.

### Option A: scheduled task (simplest, no Redis)

Run the tick as a Coolify scheduled task (a cron). It asks the app which agents
are due and dispatches them. Running it more often than an agent's cadence is
harmless, since an agent is only due once its cadence has elapsed.

```bash
APP_URL=https://app.korrith.com SERVICE_API_TOKEN=... node scripts/agent-tick.mjs
```

In Coolify: add a Scheduled Task on the app, command `node scripts/agent-tick.mjs`,
frequency `*/10 * * * *` (every ten minutes). Set `APP_URL` and
`SERVICE_API_TOKEN` in the app environment. That is all that is needed for agents
to run on cadence.

### Option B: persistent worker (Redis-backed queue)

A Redis-backed BullMQ worker schedules agents on a cadence and dispatches each
run to `POST /api/agents/run`. Run it as a long-running Coolify service (a
separate resource from the app, not the web container):

```bash
NODE_PATH=migrator/node_modules node scripts/worker.mjs
```

It needs `REDIS_URL`, `APP_URL` and `SERVICE_API_TOKEN`. It discovers the agents
to run (built-ins plus enabled custom agents) from `GET /api/agents/scheduled`,
caps concurrency at one, rate limits, and staggers schedules so a burst cannot
spike cpu.

Either driver advances each agent's last run and next run, which then show on the
agents page and the dashboard.

Keep the event table small with a daily retention task. It rolls events older
than `EVENT_RETENTION_DAYS` (default 90) into per-day summary rows and prunes the
originals, in one SQL transaction:

````bash
NODE_PATH=migrator/node_modules node scripts/retention.mjs
``` The first agent,
`cert-watch`, performs a real TLS check on each site domain, emits a
`tls.checked` event every run, and raises an insight (critical under 7 days,
watch under 21) with a drafted recommendation when a certificate is near expiry.
Argus reasoning (`ANTHROPIC_API_KEY`, fail soft when unset) ranks the finding and
drafts the recommendation. High and critical insights notify a human off-screen
via `SLACK_WEBHOOK` or `NOTIFY_WEBHOOK` when set.

## Host metrics agent

The resource gauges (cpu, memory, disk) prefer true host figures. They use the
Hostinger VPS metrics API when the plan exposes live utilization. When it does
not, run the small read-only agent on the VPS.

Install it as a hardened systemd service in one command. Over Tailscale SSH on
the VPS, with `scripts/metrics-agent.mjs`, `scripts/metrics-agent.service` and
`scripts/install-metrics-agent.sh` present (clone the repo or scp the three
files), run:

```bash
sudo bash install-metrics-agent.sh
````

The installer detects the Tailscale IPv4 and binds the agent to it only (never
public), installs Node only if missing, creates an unprivileged service user,
generates a bearer token, writes `/etc/korrith/metrics-agent.env`, and enables
the service so it restarts on failure and starts on boot. It prints the two
values to set in Coolify on the app: `METRICS_AGENT_URL` (the server's Tailscale
IP and port) and `METRICS_AGENT_TOKEN`. Re-running it is safe and preserves the
existing token unless you pass a new `METRICS_AGENT_TOKEN`.

The agent reads cpu from `/proc/stat`, memory from `/proc/meminfo` and disk from
the root filesystem, and serves them as JSON. It only reads; it never changes
anything. The app reads it server-side only via `METRICS_AGENT_URL` (and the
same token). The app container reading is used only as a last labeled fallback,
since it measures the container rather than the host.

To run it by hand instead of via systemd:

```bash
METRICS_AGENT_TOKEN=<random> METRICS_AGENT_HOST=<tailscale-ip> node scripts/metrics-agent.mjs
```

## Build order

This is Phase 1 (console redesign) plus Phase 1.5 (backup foundation). The
forward plan is in ROADMAP.md: the Argus brain, signals, quantum, reliability and
the cross-client moat.
#   k o r r i t h  
 