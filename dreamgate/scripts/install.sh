#!/usr/bin/env bash
# =============================================================================
#  DreamGate installer — run on the DDoS-protected front VPS (Ubuntu/Debian).
#  Installs Node.js if missing, puts DreamGate in /opt/dreamgate, writes a config
#  with a generated admin token, installs a systemd service, and starts it.
#
#  Usage (from inside the dreamgate folder on the server):
#    sudo bash scripts/install.sh
# =============================================================================
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive

DEST=/opt/dreamgate
PORT="${DG_LISTEN_PORT:-25565}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"

log() { echo "→ $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root (sudo bash scripts/install.sh)."

if ! command -v node >/dev/null 2>&1 || [[ "$(node -e 'console.log(process.versions.node.split(".")[0])' 2>/dev/null || echo 0)" -lt 18 ]]; then
  log "Installing Node.js 20 LTS"
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi
log "Node $(node -v)"

log "Copying DreamGate to $DEST"
mkdir -p "$DEST"
cp -a "$SRC/index.js" "$SRC/lib" "$SRC/package.json" "$DEST/"

if [[ ! -f "$DEST/routes.json" ]]; then
  echo '{ "default": null, "routes": [] }' > "$DEST/routes.json"
  log "Created empty routes.json (add servers from the control panel or the admin API)"
fi

if [[ ! -f "$DEST/config.json" ]]; then
  TOKEN="$(node -e 'console.log(require("crypto").randomBytes(24).toString("base64url"))')"
  cat > "$DEST/config.json" <<JSON
{
  "listenHost": "0.0.0.0",
  "listenPort": ${PORT},
  "routesFile": "${DEST}/routes.json",
  "adminHost": "127.0.0.1",
  "adminPort": 8090,
  "adminToken": "${TOKEN}",
  "kickMessage": "This server address is not set up here.",
  "logLevel": "info"
}
JSON
  chmod 600 "$DEST/config.json"
  log "Generated admin token (keep it secret):"
  echo "    ${TOKEN}"
fi

# An existing config wins: use its player port for the checks and firewall below.
PORT="$(node -e 'try{const c=require(process.argv[1]);if(c.listenPort)console.log(c.listenPort)}catch{}' "$DEST/config.json" 2>/dev/null || true)"
PORT="${PORT:-${DG_LISTEN_PORT:-25565}}"

id dreamgate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin dreamgate
chown -R dreamgate:dreamgate "$DEST"
chmod 600 "$DEST/routes.json"

cat > /etc/systemd/system/dreamgate.service <<UNIT
[Unit]
Description=DreamGate Minecraft routing gateway
After=network.target

[Service]
User=dreamgate
Group=dreamgate
WorkingDirectory=${DEST}
ExecStart=/usr/bin/node ${DEST}/index.js
Restart=always
RestartSec=3
# allow binding low ports without full root
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT

systemctl stop dreamgate.service 2>/dev/null || true # a reinstall must not see its own port as taken
if ss -tlnp 2>/dev/null | grep -q ":${PORT} "; then
  echo "WARNING: something is already listening on port ${PORT}:" >&2
  ss -tlnp | grep ":${PORT} " >&2 || true
  echo "Stop it (e.g. Velocity) before DreamGate can start on that port." >&2
fi

systemctl daemon-reload
systemctl enable --now dreamgate.service
sleep 2
if ! systemctl is-active --quiet dreamgate.service; then
  echo "ERROR: DreamGate failed to start. Last log lines:" >&2
  journalctl -u dreamgate -n 15 --no-pager >&2 || true
  exit 1
fi
systemctl --no-pager status dreamgate.service | head -6 || true

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${PORT}/tcp" >/dev/null || true
  log "ufw: opened ${PORT}/tcp"
fi

log "Done. DreamGate is running on port ${PORT}."
log "Manage routes with: journalctl -u dreamgate -f    and the admin API on 127.0.0.1:8090"
