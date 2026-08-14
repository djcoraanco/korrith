# Korrith data-source audit

An honest accounting of where every field shown on the Dashboard and the Argus
page gets its value. Three source classes are used:

- **Real** a live external API call (the endpoint is named) or a live read of the
  app database.
- **Derived** computed from real spine records (clients, sites, events,
  insights, initiatives, backup runs).
- **Placeholder** hardcoded or a clearly labeled fallback; not real yet.

This document describes the code as it stands on `main`. It changes no behavior.

Cross-cutting note on the resource gauges: when `HOSTINGER_API_TOKEN` is set the
gauges read the Hostinger VPS metrics API (the true host figures, matching the
Hostinger panel). When the token is absent or the call fails they fall back to
**container runtime** readings, which measure the app container, not the VPS
host, and are shown with a "container fallback" label.

## Dashboard: Platform health

| Field | Current source | What it would take to make it real |
| --- | --- | --- |
| Service pill: app | Placeholder, hardcoded `ok` (the app is rendering) | A real self health check if app degradation needs detecting |
| Service pill: postgres | Real, live `SELECT 1` via Prisma (`serviceStatus` in `src/lib/platform.ts`) | Already real |
| Service pill: redis | Real if `REDIS_HEALTH_URL` is set (HTTP GET), else Placeholder `n/a` | Set `REDIS_HEALTH_URL` to a Redis health endpoint |
| Service pill: n8n | Real if `N8N_HEALTH_URL` is set, else Placeholder `n/a` | Set `N8N_HEALTH_URL` |
| Service pill: coolify | Real if `COOLIFY_HEALTH_URL` is set, else Placeholder `n/a` | Set `COOLIFY_HEALTH_URL` |
| Service pill: tailscale | Real if `TAILSCALE_HEALTH_URL` is set, else Placeholder `n/a` | Set `TAILSCALE_HEALTH_URL` |
| errors · 24h | Placeholder, labeled `not wired` (no error ingest source exists) | A log or error ingest source writing to the Event layer, then count high-severity events in the last 24h |
| warnings · 24h | Derived, `prisma.insight.count` where severity in (high, critical), status open or acknowledged, createdAt within 24h | Already derived from real insights |
| all systems nominal | Derived, from real service health: nominal when no service pill is `down`, else "{n} services down" | Already derived; add error and warning inputs as those sources come online |

## Dashboard: Infrastructure & security

| Field | Current source | What it would take to make it real |
| --- | --- | --- |
| Header: plan | Real, Hostinger `GET /api/vps/v1/virtual-machines` (VM `plan`), else Placeholder `vps` | Set `HOSTINGER_API_TOKEN` |
| Header: region | Real, Hostinger `GET /api/vps/v1/data-centers` mapped from the VM `dataCenterId`, else `PLATFORM_REGION` env, else `not wired` | Set `HOSTINGER_API_TOKEN` (or `PLATFORM_REGION`) |
| Header: uptime | Real, Hostinger `GET /api/vps/v1/virtual-machines/{id}/metrics` (`uptime`), else `online` | Set `HOSTINGER_API_TOKEN` |
| Gauge: cpu | Real host: Hostinger metrics `cpuUsage` when the plan exposes it, else the Tailscale metrics agent (`/proc/stat`); else labeled container fallback | Set `HOSTINGER_API_TOKEN`, or run `scripts/metrics-agent.mjs` and set `METRICS_AGENT_URL` |
| Gauge: memory | Real host: Hostinger metrics `ramUsage` when exposed, else the Tailscale metrics agent (`/proc/meminfo`); else labeled container fallback | Set `HOSTINGER_API_TOKEN`, or run the metrics agent and set `METRICS_AGENT_URL` |
| Gauge: disk | Real host: Hostinger metrics `diskSpace` when exposed, else the Tailscale metrics agent (root filesystem); else labeled container fallback | Set `HOSTINGER_API_TOKEN`, or run the metrics agent and set `METRICS_AGENT_URL` |
| Gauge: bandwidth | Real, Hostinger metrics `incomingTraffic + outgoingTraffic` vs VM `bandwidth`; else Placeholder `not wired` (no container equivalent) | Set `HOSTINGER_API_TOKEN` |
| Malware scanner: status, scanned, threats, last scan | Real, Hostinger Monarx `GET /api/vps/v1/virtual-machines/{id}/monarx` (`scannedFiles`, `malicious + compromised`, `scanEndedAt`); else Placeholder `monarx scanner not reporting` | Install the Monarx agent on the VPS and set `HOSTINGER_API_TOKEN` |
| Malware scanner: auto-removal | Stated policy, shown as `auto-removal off (by config)` (we keep Monarx auto-removal disabled; the API has no field for it) | A host agent or a Monarx field that reports the live state |
| Firewall: synced status, rule count | Real, Hostinger `GET /api/vps/v1/firewall` (`isSynced`, `rules.length`; the synced firewall is chosen, else the first); else Placeholder `host only` or `not wired` | Set `HOSTINGER_API_TOKEN`; the list endpoint does not say which VM a firewall is attached to, so attachment is inferred |
| Firewall: host UFW posture (deny inbound, 80 and 443 open, ssh via tailscale, ufw configured) | Placeholder, a static documented string, not probed | A host agent that reads `ufw status` and reports it |
| Backups: restore points, cadence, last backup | Real, Hostinger `GET /api/vps/v1/virtual-machines/{id}/backups` (cadence inferred from real backup timestamps); else `vps backups: none` or `not wired` | Set `HOSTINGER_API_TOKEN`; the API exposes no schedule field, so cadence is inferred from the gap between the two most recent backups |
| Backups: off-box db restore-test (second line) | Derived, latest successful `restore_test` row in the `BackupRun` table (written by `scripts/backup.mjs` and `scripts/restore-test.mjs`) | Configure `S3_*` and schedule `backup.mjs` then `restore-test.mjs` as Coolify tasks |
| Snapshots: count, last snapshot | Real, Hostinger `GET /api/vps/v1/virtual-machines/{id}/snapshot` (`createdAt`); else `0 restore points` | Set `HOSTINGER_API_TOKEN`; a 404 means no snapshot, which is a real answer |

## Dashboard: Argus panel

| Field | Current source | What it would take to make it real |
| --- | --- | --- |
| Insight stream | Derived, real `Insight` records (`topInsights`, open or acknowledged, ranked by severity) | Already real; insights come from cert-watch and the Argus sweep |
| Stream agent and time per item | Derived, the insight `sourceAgent`, `status` and `createdAt` | Already real |
| open insights count | Derived, the real open insight count (relabeled from "cross-estate patterns" to what it is) | A real cross-client pattern engine (ROADMAP, argus-net) would add a separate patterns figure |
| Watchfloor radar targets | Derived, `buildArgusTargets` from real insights, active clients, and the cert-watch and vuln-scan agents | Already derived; quiet when there are no clients or insights |
| Watchfloor visuals (sweep, rings, eye, neural substrate) | Presentation, not data | Stays presentation until the Argus engine binds it to live jobs |

## Dashboard: instrument strip

| Field | Current source | What it would take to make it real |
| --- | --- | --- |
| clients | Real, `prisma.client.count` for the org | Already real |
| sites under watch | Real, `prisma.site.count` for the org | Already real |
| open insights | Real, `prisma.insight.count` where status in (open, acknowledged) | Already real |
| security posture | Derived, provisional score `100 - penalties` from real open insights by severity, delta `provisional`; `not yet measured` when no events have been collected | Phase 2 posture agents (header-scan, ssl-grade) computing a real score from posture events |
| quantum readiness | Pending, shown as `n/a` with delta `crypto-probe pending` (no invented percent) | Phase 4 crypto-probe agent producing a crypto inventory and readiness score |
| threats blocked · 24h | Derived, real count of `threat.blocked` events in 24h (currently 0), delta `no threat agent yet` | Phase 3 sentinel or CrowdSec emitting `threat.blocked` events into the Event store |

## Argus page telemetry (`/argus`)

| Field | Current source | What it would take to make it real |
| --- | --- | --- |
| clients | Real, `prisma.client.count` | Already real |
| sites | Real, `prisma.site.count` | Already real |
| checks | Real, `prisma.event.count` (every agent run writes events) | Already real; grows as agents run |
| insights | Real, `openInsightCount` (open or acknowledged) | Already real |
| agents | Real, the agent registry size (`Object.keys(agents).length`), currently 1 (cert-watch) | Grows as agents are added to the registry |
| greeting name, date | Real, the signed-in user name and the server date | Already real |
| Approvals rail | Real, the live queue of pending `Initiative` records | Already real |

## Specifically confirmed

- **cpu / memory / disk utilization.** True host metrics: the Hostinger VPS
  metrics API (`/metrics`: `cpuUsage`, `ramUsage`, `diskSpace`) when the plan
  exposes live utilization, otherwise a read-only metrics agent on the VPS
  (`scripts/metrics-agent.mjs`, reachable only over Tailscale, read via
  `METRICS_AGENT_URL`). The app-container reading is used only as a last labeled
  fallback, since it measures the container, not the host.
- **region.** Hostinger `/data-centers` mapped from the VM `dataCenterId`; falls
  back to the `PLATFORM_REGION` env var, then `not wired`.
- **malware last-scan and count.** Hostinger Monarx endpoint
  (`/virtual-machines/{id}/monarx`): `scanEndedAt`, `scannedFiles`, and
  `malicious + compromised`. Placeholder when the agent is not reporting.
  Auto-removal is not exposed by the API.
- **firewall synced status.** Hostinger `/firewall` list, the `isSynced` field
  and `rules.length`. The host UFW posture line is a static documented string,
  not probed.
- **backups and restore-test.** The VPS backup restore points and inferred
  cadence come from the Hostinger `/backups` endpoint. The off-box database
  restore-test on the second line is derived from the `BackupRun` table, which
  the backup and restore-test scripts write.
- **security posture score.** Provisional score derived only from real open insights by severity, clearly labeled provisional, or "not yet measured" when no events exist. No invented number.
- **quantum readiness.** Shown as "n/a" with "crypto-probe pending". No invented percent.
- **threats blocked 24h.** Real count of `threat.blocked` events in the last 24h (currently 0), labeled "no threat agent yet". No invented number.
- **ANTHROPIC_API_KEY and the Argus reasoning client.** The reasoning client in
  `src/lib/argus-reasoning.ts` reads `process.env.ANTHROPIC_API_KEY`
  (`reasoningConfigured()` returns whether it is set). Its `rankFinding` function
  is called by the cert-watch agent for every finding to rank severity and draft
  a recommendation; it **fails soft** to a deterministic fallback recommendation
  when the key is missing or the call errors, with a five minute cache and a
  simple rate limit. The Argus sweep path (`runArgusInsights`, behind
  `POST /api/argus/run`) now **fails soft** when the key is absent: instead of
  erroring it runs the registered agents directly (the deterministic path) and
  records a Version Log entry. In the environment that
  produced this audit the key is **not set**, so reasoning would use the
  deterministic fallback. Whether it is set in production is a Coolify
  environment fact that cannot be read from the codebase. To confirm in a running
  deployment: a cert-watch insight recommendation that reads exactly
  "The certificate for X expires in N days. Renew or replace it before it
  lapses." is the deterministic fallback (key absent); a varied, model-written
  recommendation means the key is set and the reasoning client is being called.

## How to make the placeholders real, in short

1. Set `HOSTINGER_API_TOKEN` in Coolify. That turns the gauges, region, header,
   malware, firewall, snapshots and the VPS backups line from fallbacks and
   placeholders into live Hostinger data.
2. Set `ANTHROPIC_API_KEY` to get model-drafted recommendations instead of the
   deterministic fallback, and to enable the Argus sweep.
3. Schedule the backup and restore-test scripts and set `S3_*` to fill the
   off-box backup history.
4. Build the Phase 2 and Phase 3 agents (posture, vulnerability, threat
   detection) to replace the hardcoded security posture, quantum readiness and
   threats-blocked numbers with figures computed from real events.
5. Add a host agent to make UFW status, host errors and a true host signal live.
