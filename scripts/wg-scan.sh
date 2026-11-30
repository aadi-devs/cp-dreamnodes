#!/usr/bin/env bash
# =============================================================================
#  DreamNodes Control — read-only network scan
#  Lists WireGuard interfaces, peers, configs (private keys hidden), forwarding
#  (NAT) rules, routing rules and listening UDP ports. Changes nothing.
#  Output: sections that start with "=== name ===".
# =============================================================================
set -u
sec() { echo "=== $1 ==="; }
hide_keys() { sed -E 's/^([[:space:]]*(PrivateKey|PresharedKey)[[:space:]]*=).*/\1 (hidden)/I'; }

sec meta
# shellcheck source=/dev/null
. /etc/os-release 2>/dev/null || true
echo "hostname=$(hostname 2>/dev/null)"
echo "os=${PRETTY_NAME:-unknown}"
echo "uid=$(id -u)"
echo "kernel=$(uname -r)"
echo "wg_tools=$(command -v wg >/dev/null 2>&1 && echo 1 || echo 0)"
echo "wg_module=$( { [ -d /sys/module/wireguard ] || modinfo wireguard >/dev/null 2>&1; } && echo 1 || echo 0)"
echo "ip_forward=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?)"
echo "ufw=$(command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | head -1 | awk '{print $2}' || echo none)"
echo "time=$(date +%s)"

sec links
ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1

sec dump
if command -v wg >/dev/null 2>&1; then
  wg show all dump 2>/dev/null | awk -F'\t' 'BEGIN{OFS="\t"} NF==5{$2="(hidden)"} NF==9{$3="(hidden)"} {print}'
fi

sec fwmark
command -v wg >/dev/null 2>&1 && wg show all fwmark 2>/dev/null

sec addr
ip -4 -o addr show 2>/dev/null | awk '{print $2, $4}'

sec routes
ip -4 route show table all 2>/dev/null | grep -vE '^(local|broadcast) ' | head -300

sec rules
ip rule show 2>/dev/null

sec udp
ss -Huln 2>/dev/null | awk '{print $4}'

sec nat
iptables-save -t nat 2>/dev/null | grep -E '^-A ' | head -1000

sec nft
command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -iE 'dnat|snat|masquerade' | head -200

sec services
systemctl list-units --all --no-legend --plain 'wg-quick@*' 2>/dev/null | awk '{print $1, $3, $4}'

sec confs
for f in /etc/wireguard/*.conf; do
  [ -f "$f" ] || continue
  echo "$(basename "$f") $(hide_keys < "$f" | base64 -w0)"
done

sec end
