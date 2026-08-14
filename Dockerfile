# Multi-stage build for the Korrith dashboard. Produces a small standalone
# Next.js server that listens on port 3000, ready for Coolify to build from the
# repo deploy key.
#
# SECRETS POLICY (load-bearing). Every secret the app reads (ANTHROPIC_API_KEY,
# AUTH_SECRET, AUTH_URL, AUTH_TRUST_HOST, B2_KEY_ID, B2_APP_KEY, SERVICE_API_TOKEN,
# METRICS_AGENT_TOKEN, TAILSCALE_API_KEY, HOSTINGER_API_TOKEN, KORRITH_CRON_SECRET,
# CROWDSEC_BOUNCER_KEY, SEED_OWNER_PASSWORD) is a RUNTIME secret, read from process.env
# inside the running container. NONE of them is declared as an ARG or ENV in any stage
# of this Dockerfile, so none is ever baked into an image layer. The build needs none of
# them: `npm run build` succeeds with all of them unset, and a build produced without
# AUTH_SECRET still logs in correctly when AUTH_SECRET is supplied only at runtime
# (next-auth v5 reads it from the runtime environment, it is not baked at build). Because
# the build needs none of them, none needs a BuildKit secret mount either.
#
# These must therefore be configured in Coolify as RUNTIME-only: do NOT mark them
# "Available at build time". Coolify injects every build-time-flagged variable as a
# per-stage build ARG, which is exactly one SecretsUsedInArgOrEnv warning per secret per
# stage (13 secrets times the 8 stages below is the 104 warnings). Keeping them
# runtime-only stops that injection at the source and keeps them out of the build
# entirely. Never add an ARG or ENV for any of them here.

# Pinned scanner versions, single-sourced as global ARGs so the COPY-from source
# images and the runtime version checks below never skew.
ARG TRIVY_VERSION=0.58.1
ARG GITLEAKS_VERSION=8.21.2
ARG SEMGREP_VERSION=1.140.0

FROM node:22-alpine AS base
RUN apk add --no-cache libc6-compat openssl
WORKDIR /app

# ---- Scanner source images -------------------------------------------------
# The Layer 2 scanners are sourced by COPY --from pinned OFFICIAL images rather than
# curl/pip downloads at build time. A flaky GitHub/PyPI fetch can no longer leave a
# silently missing binary: the official images are pulled deterministically and the
# hard version check in the runner (below) fails the build if any binary is absent.
# Trivy and gitleaks ship static Go binaries that run on musl, so they are copied
# straight in from their Alpine-based official images.
FROM aquasec/trivy:${TRIVY_VERSION} AS trivy-bin
FROM ghcr.io/gitleaks/gitleaks:v${GITLEAKS_VERSION} AS gitleaks-bin

# Semgrep is Python plus a native core, so it cannot be reduced to a single copyable
# binary on a different libc. It is installed into an isolated venv on the SAME Alpine
# base as the runner, using the pinned version's prebuilt musllinux x86_64 wheel (no
# from-source build), and the venv is copied into the runner. The build FAILS here if
# semgrep does not install or run (no best-effort fallback).
FROM base AS semgrep-bin
ARG SEMGREP_VERSION
RUN apk add --no-cache python3 py3-pip \
  && python3 -m venv --copies /opt/semgrep \
  && /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" \
  && /opt/semgrep/bin/semgrep --version

# ---- Dependencies (full, for the build) ------------------------------------
FROM base AS deps
COPY package.json package-lock.json* ./
COPY prisma ./prisma
RUN npm install --no-audit --no-fund

# ---- Migrator dependencies (for the migrate-on-boot toolchain and scripts) --
# Only the packages the migrate-on-boot step and the scheduled scripts actually
# need (the Prisma CLI and client, bcryptjs, ioredis, bullmq), at the versions
# pinned in package.json, plus the generated client. This keeps the server-only
# packages (next, react, the Anthropic SDK and the whole dev toolchain) out of
# the migrator tree, which drops it from roughly 900 mb to under 300 mb.
FROM base AS prod-deps
COPY package.json ./full-package.json
COPY prisma ./prisma
RUN node -e "const p=require('./full-package.json').dependencies; const pick=['prisma','@prisma/client','bcryptjs','ioredis','bullmq']; const deps={}; for (const n of pick) deps[n]=p[n]; require('fs').writeFileSync('package.json', JSON.stringify({ name: 'korrith-migrator', private: true, dependencies: deps }))" \
  && npm install --no-audit --no-fund \
  && node node_modules/prisma/build/index.js generate

# ---- Build -----------------------------------------------------------------
FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# prisma generate runs via the build script; standalone output is produced here.
RUN npm run build

# Assemble the real infrastructure-as-code into one readable directory so config-posture
# (Trivy misconfiguration) has actual config to scan in the standalone runtime, where the
# bundle otherwise ships no config files. EVERY copy is presence-guarded so a file that is
# absent from the build context (e.g. the Dockerfile when .dockerignore excludes it) can
# never fail the build: the assembly always succeeds, and when the directory ends up empty
# config-posture reports an honest unavailable, never a clean bill. The scan reads only
# this directory.
RUN mkdir -p /app/.korrith-config \
  && { [ -f Dockerfile ] && cp Dockerfile /app/.korrith-config/Dockerfile || true; } \
  && for f in docker-compose.yml docker-compose.yaml compose.yml compose.yaml; do \
       if [ -f "$f" ]; then cp "$f" /app/.korrith-config/; fi; \
     done \
  && for d in k8s kubernetes manifests deploy; do \
       if [ -d "$d" ]; then cp -r "$d" "/app/.korrith-config/$d"; fi; \
     done

# ---- Runtime ---------------------------------------------------------------
FROM base AS runner
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
ENV HOSTNAME=0.0.0.0

# Git short sha, passed at build time and shown in the top bar build label.
# Coolify: pass --build-arg BUILD_SHA=$(git rev-parse --short HEAD). A runtime
# BUILD_SHA env var still overrides this if set.
ARG BUILD_SHA=dev
ENV BUILD_SHA=$BUILD_SHA

RUN addgroup --system --gid 1001 nodejs \
  && adduser --system --uid 1001 nextjs

# postgresql-client provides the libpq client binaries that reach this final
# runtime stage on PATH: pg_dump for the nightly off-site backup, and
# psql/createdb/dropdb for backup-verify's restore-into-scratch (it creates and
# drops a disposable korrith_bkpverify_* scratch database, never prod). gitleaks and
# Trivy (below) are likewise installed into this runner stage.
RUN apk add --no-cache postgresql-client

# Headless Chromium for the PDF report export (/cybersecurity/report/pdf renders
# the report HTML to PDF via playwright-core). Playwright's own downloaded
# Chromium is built against glibc and does NOT run on Alpine/musl, so we install
# the system chromium build and point playwright-core at it by executablePath.
# nss, freetype, harfbuzz and the font packages are the runtime libraries and
# fonts Chromium needs to actually launch and render text (not just exist on
# disk). The Inter/JetBrains stack in the report falls back cleanly to these.
RUN apk add --no-cache \
      chromium \
      nss \
      freetype \
      harfbuzz \
      ca-certificates \
      ttf-freefont \
      font-noto \
      font-noto-emoji
# The PDF route resolves the browser from PW_CHROMIUM first; pin it to the system
# chromium so the route never falls back to Playwright's (absent) download path.
ENV PW_CHROMIUM=/usr/bin/chromium-browser

# Layer 2 scanner binaries, copied from the pinned official images (above) rather than
# downloaded at build time, so a flaky GitHub/PyPI fetch can no longer ship a silently
# missing binary. They land in /usr/local/bin, which is on PATH for the standalone
# server (node runs as the nextjs user and inherits it).
#
# Trivy drives three capabilities: vuln-scan (SCA, CVEs), the SBOM inventory, and
# config-posture (misconfig). The online vuln DB is needed ONLY by the CVE paths
# (vuln-scan, and the SBOM VEX cross-ref); it downloads to this writable cache on first
# use. The SBOM INVENTORY (license scanner) and config-posture (misconfig) do NOT use
# the vuln DB and light up without it (the runners run those passes with
# --skip-db-update). gitleaks drives secret-scan; semgrep drives SAST.
ENV TRIVY_CACHE_DIR=/tmp/trivy-cache
COPY --from=trivy-bin /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks-bin /usr/bin/gitleaks /usr/local/bin/gitleaks

# Semgrep: the venv built on the same Alpine base is copied in; python3 (no pip)
# provides the interpreter and stdlib the venv references. It runs fully OFFLINE at
# scan time (the app passes a vendored --config, --metrics off, --disable-version-check).
# Semgrep writes a settings file and version cache on EVERY run; the runner ALWAYS
# redirects these to a fresh per-run directory it owns (semgrepEnv: HOME, TMPDIR and
# SEMGREP_SETTINGS_FILE on a scannerWorkdir under /tmp), so a scan never depends on a
# shared path being writable. The shared fallback points under /tmp, NEVER under /app:
# the prod failure was a root-owned /app/.semgrep/settings.yml (written by the build's
# `semgrep --version` running as root while SEMGREP_SETTINGS_FILE pointed into /app),
# which the non-root nextjs user then could not read while Trivy misconfig (config-posture)
# walked /app, surfacing as "permission denied reading /app/.semgrep/settings.yml". Keeping
# this state out of /app removes that at the root.
RUN apk add --no-cache python3 libstdc++
COPY --from=semgrep-bin /opt/semgrep /opt/semgrep
ENV PATH="/opt/semgrep/bin:${PATH}"
ENV SEMGREP_SETTINGS_FILE=/tmp/semgrep/settings.yml
ENV SEMGREP_VERSION_CACHE_PATH=/tmp/semgrep/version
ENV SEMGREP_SEND_METRICS=off

# HARD build-time guarantee: fail the build loudly if any scanner binary did not land,
# rather than shipping a silently degraded image. Runtime capability degradation stays
# honest, but the image must contain the binaries.
# PROD-CONFIRM: after a deploy, trivy/gitleaks/semgrep all answer --version on the box,
# and the SBOM, SAST, config-posture and secret-scan cards read live/clean (not
# unavailable). Because this check passed at build, a card that is still unavailable is a
# RUNTIME issue (e.g. the Trivy vuln-DB registry blocked for the CVE cross-ref, or no
# writable cache), not a missing binary. vuln-scan's Trivy half contributes once the box
# can reach the Trivy vuln-DB registry.
# The semgrep --version below runs as root; HOME and the settings file are forced under
# /tmp for this command so it never writes a root-owned file under /app.
RUN trivy --version && gitleaks version && HOME=/tmp SEMGREP_SETTINGS_FILE=/tmp/semgrep/settings.yml semgrep --version

# The estate's own source tree, so the source-scanning Layer 2 capabilities (SAST via
# Semgrep, and secret-scan) actually have real source to scan in the standalone runtime
# (the standalone bundle ships compiled output, not the TypeScript source). Read-only
# input to the scanners; never served.
COPY --from=builder /app/src ./src

# The dependency manifest, so Trivy fs can scan it in the standalone runtime where
# npm and the full node_modules are not present.
COPY --from=builder /app/package.json /app/package-lock.json ./

# The assembled infrastructure-as-code (Dockerfile, any compose file, any k8s manifests)
# so config-posture (Trivy misconfiguration) has real config to scan in the standalone
# runtime. config-posture reads KORRITH_CONFIG_SCAN_DIR; pinning it here means the scan
# finds this directory regardless of the server's working directory. When the directory
# is genuinely empty the capability reports an honest "config files not present"
# unavailable, never a clean bill.
COPY --from=builder /app/.korrith-config ./.korrith-config
ENV KORRITH_CONFIG_SCAN_DIR=/app/.korrith-config

# Generated Prisma client and query engine for the running server. These are
# what the standalone bundle needs at request time.
COPY --from=builder /app/node_modules/.prisma ./node_modules/.prisma
COPY --from=builder /app/node_modules/@prisma ./node_modules/@prisma
COPY --from=builder /app/prisma ./prisma

# Prisma CLI toolchain plus the scheduled-task dependencies for the
# migrate-on-boot step and the worker, backup and retention scripts. Sourced from
# the prod-only install (dev dependencies pruned), kept in a separate directory
# so the standalone server bundle stays slim. The full prod tree is what
# guarantees `prisma migrate deploy` resolves CLI-only transitive dependencies
# (for example @prisma/config and its dependency effect).
COPY --from=prod-deps /app/node_modules ./migrator/node_modules

# Backup, restore and restore-test scripts for scheduled tasks. They use the
# Prisma client from migrator/node_modules (run with NODE_PATH=migrator/node_modules).
COPY --from=builder /app/scripts ./scripts

# Standalone server bundle and static assets.
COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

COPY --chmod=0755 docker-entrypoint.sh ./docker-entrypoint.sh

USER nextjs
EXPOSE 3000

# Apply pending migrations, then start the server.
ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["node", "server.js"]
