#!/usr/bin/env bash
# =============================================================================
#  DreamNodes Control — apply hub config
#  Usage: bash wg-apply.sh DIR   (DIR holds dntun.conf and tunnel-rules.sh from the panel)
#
#  Puts the hub private key into the config (it never leaves this server), installs
#  the forwarding rules and applies everything without dropping existing tunnels.
# =============================================================================
set -Eeuo pipefail
DIR="$1"
die() { echo "::error::$*"; exit 1; }
trap 'echo "::error::Command failed (line $LINENO): $BASH_COMMAND"' ERR

[[ -f /etc/wireguard/dntun.key ]] || die "Hub key missing — run hub setup again."
install -m 700 "$DIR/tunnel-rules.sh" /etc/dreamnodes/tunnel-rules.sh
KEY="$(cat /etc/wireguard/dntun.key)"
umask 077
sed "s|__PRIVATE_KEY__|${KEY}|" "$DIR/dntun.conf" > /etc/wireguard/dntun.conf

if ip link show dntun >/dev/null 2>&1; then
  wg syncconf dntun <(wg-quick strip dntun)
  /etc/dreamnodes/tunnel-rules.sh up
  echo "→ Hub config updated live"
else
  systemctl enable wg-quick@dntun >/dev/null 2>&1
  systemctl restart wg-quick@dntun
  echo "→ Hub tunnel started"
fi
systemctl enable wg-quick@dntun >/dev/null 2>&1 || true
echo "::result::peers=$(wg show dntun peers | wc -l)"
rm -rf "$DIR"
