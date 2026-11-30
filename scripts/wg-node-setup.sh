#!/usr/bin/env bash
# =============================================================================
#  DreamNodes Control — WireGuard node setup (a backend server behind the hub)
#  Usage: bash wg-node-setup.sh /path/to/node.env
#         (sets TUNNEL_IP, HUB_PUBLIC_KEY, HUB_ENDPOINT, MTU)
#
#  Connects this server to the hub over interface dntun. Only traffic that ARRIVES
#  through the tunnel is answered through the tunnel (policy routing + connmark),
#  so players keep their real IPs and the server's own internet access and SSH are
#  unchanged. Works with Docker/Wings published ports.
# =============================================================================
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
# shellcheck source=/dev/null
source "$1"
MTU="${MTU:-1420}"

log()    { echo "→ $*"; }
result() { echo "::result::$1=$2"; }
die()    { echo "::error::$*"; exit 1; }
trap 'echo "::error::Command failed (line $LINENO): $BASH_COMMAND"' ERR

[[ $EUID -eq 0 ]] || die "Run as root."
[[ "$TUNNEL_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Bad tunnel IP"
# shellcheck source=/dev/null
. /etc/os-release
case "$ID" in ubuntu|debian) log "OS: $PRETTY_NAME" ;; *) die "Unsupported OS: $PRETTY_NAME (use Ubuntu or Debian)." ;; esac

log "Installing WireGuard"
apt-get -q -y -o DPkg::Lock::Timeout=300 update >/dev/null
apt-get -q -y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold install wireguard-tools iptables iproute2 >/dev/null

if ! ip link add dntest type wireguard 2>/dev/null; then
  die "This kernel has no WireGuard support (common on OpenVZ/LXC). Use a KVM VPS."
fi
ip link del dntest

mkdir -p /etc/wireguard /etc/dreamnodes
chmod 700 /etc/wireguard /etc/dreamnodes
[[ -f /etc/wireguard/dntun.key ]] || (umask 077; wg genkey > /etc/wireguard/dntun.key)
PUB="$(wg pubkey < /etc/wireguard/dntun.key)"

# ---- routing helper used by wg-quick PostUp/PostDown ----
cat > /etc/dreamnodes/tunnel-node.sh <<'NODESH'
#!/bin/sh
# Answer tunnel traffic through the tunnel. Managed by DreamNodes Control.
T=51820
M=0xca6c
IP=__TUNNEL_IP__
ipt() { iptables -w "$@"; }

ip rule del fwmark $M lookup $T 2>/dev/null || true
ip rule del from $IP lookup $T 2>/dev/null || true
ip route flush table $T 2>/dev/null || true
ipt -t mangle -D PREROUTING -j DN-NODE 2>/dev/null || true
ipt -t mangle -D OUTPUT -j DN-NODE-OUT 2>/dev/null || true
ipt -t mangle -F DN-NODE 2>/dev/null || true
ipt -t mangle -X DN-NODE 2>/dev/null || true
ipt -t mangle -F DN-NODE-OUT 2>/dev/null || true
ipt -t mangle -X DN-NODE-OUT 2>/dev/null || true
[ "${1:-up}" = "down" ] && exit 0

sysctl -q -w net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.default.rp_filter=2 net.ipv4.conf.all.src_valid_mark=1
sysctl -q -w net.ipv4.conf.dntun.rp_filter=2 2>/dev/null || true
ip route replace default dev dntun table $T
ip rule add fwmark $M lookup $T priority 5100
ip rule add from $IP lookup $T priority 5101

ipt -t mangle -N DN-NODE
ipt -t mangle -N DN-NODE-OUT
ipt -t mangle -A DN-NODE -i dntun -m conntrack --ctstate NEW -j CONNMARK --set-mark $M
ipt -t mangle -A DN-NODE ! -i dntun -m connmark --mark $M -j MARK --set-mark $M
ipt -t mangle -A DN-NODE -i dntun -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ipt -t mangle -A DN-NODE-OUT -m connmark --mark $M -j MARK --set-mark $M
ipt -t mangle -I PREROUTING 1 -j DN-NODE
ipt -t mangle -I OUTPUT 1 -j DN-NODE-OUT
NODESH
sed -i "s|__TUNNEL_IP__|${TUNNEL_IP}|" /etc/dreamnodes/tunnel-node.sh
chmod 700 /etc/dreamnodes/tunnel-node.sh

umask 077
cat > /etc/wireguard/dntun.conf <<CONF
# Managed by DreamNodes Control
[Interface]
Address = ${TUNNEL_IP}/32
PrivateKey = $(cat /etc/wireguard/dntun.key)
Table = off
MTU = ${MTU}
PostUp = /etc/dreamnodes/tunnel-node.sh up
PostDown = /etc/dreamnodes/tunnel-node.sh down

[Peer]
PublicKey = ${HUB_PUBLIC_KEY}
Endpoint = ${HUB_ENDPOINT}
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
CONF

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow in on dntun >/dev/null
  log "ufw: allowed incoming traffic on the tunnel"
fi

systemctl enable wg-quick@dntun >/dev/null 2>&1
systemctl restart wg-quick@dntun
log "Tunnel interface dntun is up with IP ${TUNNEL_IP}"
result public_key "$PUB"
