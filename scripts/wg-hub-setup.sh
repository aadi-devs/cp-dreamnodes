#!/usr/bin/env bash
# =============================================================================
#  DreamNodes Control — WireGuard hub setup (the DDoS-protected VPS)
#  Usage: bash wg-hub-setup.sh /path/to/hub.env   (sets LISTEN_PORT, GATEWAY_CIDR, SSH_PORT)
#
#  Installs WireGuard, creates the hub key (kept only on this server), enables IP
#  forwarding and opens the WireGuard port. Peers and forwarding rules are pushed
#  later by the control panel (wg-apply.sh). Interface: dntun
# =============================================================================
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
# shellcheck source=/dev/null
source "$1"
LISTEN_PORT="${LISTEN_PORT:-51820}"
SSH_PORT="${SSH_PORT:-22}"

log()    { echo "→ $*"; }
result() { echo "::result::$1=$2"; }
die()    { echo "::error::$*"; exit 1; }
trap 'echo "::error::Command failed (line $LINENO): $BASH_COMMAND"' ERR

[[ $EUID -eq 0 ]] || die "Run as root."
# shellcheck source=/dev/null
. /etc/os-release
case "$ID" in ubuntu|debian) log "OS: $PRETTY_NAME" ;; *) die "Unsupported OS: $PRETTY_NAME (use Ubuntu or Debian)." ;; esac

log "Installing WireGuard"
apt-get -q -y -o DPkg::Lock::Timeout=300 update >/dev/null
apt-get -q -y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold install wireguard-tools iptables iproute2 curl >/dev/null

if ! ip link add dntest type wireguard 2>/dev/null; then
  die "This kernel has no WireGuard support (common on OpenVZ/LXC). Use a KVM VPS."
fi
ip link del dntest

mkdir -p /etc/wireguard /etc/dreamnodes
chmod 700 /etc/wireguard /etc/dreamnodes
if [[ ! -f /etc/wireguard/dntun.key ]]; then
  (umask 077; wg genkey > /etc/wireguard/dntun.key)
  log "Created hub key"
else
  log "Reusing existing hub key"
fi
PUB="$(wg pubkey < /etc/wireguard/dntun.key)"

cat > /etc/sysctl.d/99-dreamnodes-tunnel.conf <<'SYSCTL'
net.ipv4.ip_forward = 1
SYSCTL
sysctl -q -p /etc/sysctl.d/99-dreamnodes-tunnel.conf

IFACE="$(ip -4 route show default | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')"
[[ -n "$IFACE" ]] || die "Could not find the default network interface."
IPS="$(ip -4 -o addr show dev "$IFACE" scope global | awk '{print $4}' | cut -d/ -f1 | paste -sd, -)"
PRIMARY="$(ip -4 route get 1.1.1.1 | grep -oP 'src \K[0-9.]+' || true)"
PUBLIC="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || echo "$PRIMARY")"
log "Interface $IFACE with IPs: $IPS (public: $PUBLIC)"

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${LISTEN_PORT}/udp" >/dev/null
  ufw allow "${SSH_PORT}/tcp" >/dev/null
  log "ufw: opened ${LISTEN_PORT}/udp"
fi

result public_key "$PUB"
result iface "$IFACE"
result ips "$IPS"
result primary_ip "$PRIMARY"
result public_ip "$PUBLIC"
log "Hub ready"
