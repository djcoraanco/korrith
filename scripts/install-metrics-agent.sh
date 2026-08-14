#!/usr/bin/env bash
#
# One-command installer for the Korrith host metrics agent on a production VPS.
#
# It places scripts/metrics-agent.mjs on the host, runs it as a hardened,
# read-only systemd service bound to the Tailscale interface only (never
# public), reads its bearer token from /etc/korrith/metrics-agent.env, restarts
# on failure and starts on boot. Node is installed only if missing. No runtime
# dependencies beyond Node and coreutils.
#
# Run as root from the scripts/ directory of a checkout (or after scp'ing
# scripts/metrics-agent.mjs and scripts/metrics-agent.service next to this file):
#
#   sudo bash install-metrics-agent.sh
#
# Override defaults with env vars:
#   METRICS_AGENT_HOST   Tailscale IPv4 to bind to (default: tailscale ip -4)
#   METRICS_AGENT_PORT   port to listen on (default: 9101)
#   METRICS_AGENT_TOKEN  bearer token (default: generated; preserved on re-run)
#
set -euo pipefail

SERVICE_USER="korrith-metrics"
INSTALL_DIR="/opt/korrith"
ENV_DIR="/etc/korrith"
ENV_FILE="${ENV_DIR}/metrics-agent.env"
UNIT_DST="/etc/systemd/system/metrics-agent.service"
PORT="${METRICS_AGENT_PORT:-9101}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_SRC="${SCRIPT_DIR}/metrics-agent.mjs"
UNIT_SRC="${SCRIPT_DIR}/metrics-agent.service"

say() { printf '  %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: sudo bash install-metrics-agent.sh"
[ -f "$AGENT_SRC" ] || die "metrics-agent.mjs not found next to this script ($AGENT_SRC)"
[ -f "$UNIT_SRC" ] || die "metrics-agent.service not found next to this script ($UNIT_SRC)"

# 1) Bind address: the Tailscale IPv4. Binding here keeps the agent off the
#    public interface entirely.
HOST="${METRICS_AGENT_HOST:-}"
if [ -z "$HOST" ]; then
  HOST="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
fi
[ -n "$HOST" ] || die "no Tailscale IPv4 found. Set METRICS_AGENT_HOST=<tailscale-ip> and re-run."
say "binding to ${HOST}:${PORT} (Tailscale interface only)"

# 2) Node, installed only if missing. Require a major recent enough for statfs.
node_ok() { command -v node >/dev/null 2>&1 && [ "$(node -e 'process.stdout.write(String(process.versions.node.split(".")[0]))' 2>/dev/null || echo 0)" -ge 18 ]; }
if node_ok; then
  say "node present: $(node -v)"
else
  say "installing node (none suitable found)"
  if command -v apt-get >/dev/null 2>&1; then
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
    apt-get install -y nodejs
  elif command -v dnf >/dev/null 2>&1; then
    curl -fsSL https://rpm.nodesource.com/setup_20.x | bash -
    dnf install -y nodejs
  elif command -v yum >/dev/null 2>&1; then
    curl -fsSL https://rpm.nodesource.com/setup_20.x | bash -
    yum install -y nodejs
  else
    die "no supported package manager (apt/dnf/yum). Install Node 20+ manually and re-run."
  fi
  node_ok || die "node install did not produce a suitable version"
  say "node installed: $(node -v)"
fi

# 3) Dedicated unprivileged service user.
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  say "created service user ${SERVICE_USER}"
else
  say "service user ${SERVICE_USER} exists"
fi

# 4) Place the agent.
install -d -m 0755 "$INSTALL_DIR"
install -m 0644 "$AGENT_SRC" "${INSTALL_DIR}/metrics-agent.mjs"
say "installed agent to ${INSTALL_DIR}/metrics-agent.mjs"

# 5) Token and env file. Preserve an existing token on re-run unless one is given.
TOKEN="${METRICS_AGENT_TOKEN:-}"
if [ -z "$TOKEN" ] && [ -f "$ENV_FILE" ]; then
  TOKEN="$(grep -E '^METRICS_AGENT_TOKEN=' "$ENV_FILE" | head -n1 | cut -d= -f2- || true)"
fi
if [ -z "$TOKEN" ]; then
  if command -v openssl >/dev/null 2>&1; then
    TOKEN="$(openssl rand -hex 32)"
  else
    TOKEN="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  say "generated a new bearer token"
else
  say "using existing bearer token"
fi

install -d -m 0750 "$ENV_DIR"
umask 077
cat > "$ENV_FILE" <<EOF
# Korrith host metrics agent. Read by the systemd unit. Keep this file private.
METRICS_AGENT_HOST=${HOST}
METRICS_AGENT_PORT=${PORT}
METRICS_AGENT_TOKEN=${TOKEN}
EOF
chown "root:${SERVICE_USER}" "$ENV_FILE"
chmod 0640 "$ENV_FILE"
say "wrote ${ENV_FILE} (0640, ${SERVICE_USER} readable)"

# 6) Install and start the service.
install -m 0644 "$UNIT_SRC" "$UNIT_DST"
systemctl daemon-reload
systemctl enable --now metrics-agent >/dev/null 2>&1 || systemctl restart metrics-agent
sleep 1
systemctl --no-pager --full status metrics-agent | sed -n '1,6p' || true

# 7) Local smoke test over the Tailscale bind address.
if command -v curl >/dev/null 2>&1; then
  if curl -fsS -H "Authorization: Bearer ${TOKEN}" "http://${HOST}:${PORT}/" >/dev/null 2>&1; then
    say "agent responded on http://${HOST}:${PORT}/"
  else
    say "warning: agent did not respond yet; check: journalctl -u metrics-agent -e"
  fi
fi

cat <<EOF

Done. Set these two values in Coolify on the Korrith app, then redeploy:

  METRICS_AGENT_URL=http://${HOST}:${PORT}
  METRICS_AGENT_TOKEN=${TOKEN}

The agent is bound to the Tailscale interface only and serves read-only cpu,
memory and disk. Manage it with:

  systemctl status metrics-agent
  journalctl -u metrics-agent -e
EOF
