# DreamGate

A hostname-routing Minecraft Java gateway. One DDoS-protected front VPS accepts all
players on a single port, reads the domain each player connected with, and forwards
them to the right backend server — like Velocity, but fronting **many** backends and
with no Minecraft server running on the front box.

Built because an inbound WireGuard/UDP tunnel kept getting dropped during DDoS
mitigation. DreamGate talks to backends over **outbound TCP**, which survives
mitigation far better, and it preserves each player's real IP with PROXY protocol.

```
                 players
                    │  survival.dreamnodes.cloud  ┐
                    │  skyblock.dreamnodes.cloud  ├─ all on port 25565
                    ▼                             ┘
        ┌───────────────────────────┐
        │  Protected front VPS      │   reads the hostname in the MC handshake
        │  DreamGate (this app)     │
        └───────────┬───────────────┘
            outbound TCP │ (+ PROXY protocol → real player IP)
          ┌─────────────┼───────────────┐
          ▼             ▼               ▼
   survival backend  skyblock backend  …each its own VPS/port
```

## What it does

- **Routes by domain.** `survival.x` → backend A, `skyblock.x` → backend B. One listen port, many backends. Supports `*.mc.x` wildcards and a default backend.
- **UDP too.** Bedrock (Geyser) and Simple Voice Chat on the same ports, per route.
- **Port ranges, same port.** One route like `25500-40000 → node IP` sends every port to the same port on the node — built for hosting many customer servers.
- **Routes by port (and IP).** `front-ip:25570` → backend A, `front-ip:25571` → backend B. Ports open automatically when you add a route and close when you remove it. A route can also match which front IP the player used, for VPSes with several IPs.
- **Preserves player IPs** with PROXY protocol v2 (per route). Backends see the real player, so bans, geo and anti-abuse keep working.
- **Independent backends.** The front only forwards; if it dies, backends keep running. If a backend is down, the player gets a clean "offline" kick instead of a hang.
- **Live route management.** Add or change a route via the admin API (or the DreamNodes control panel) with no restart — it hot-reloads `routes.json`.
- **No dependencies.** Pure Node.js (built-in `net`/`http` only).

## Install (on the protected front VPS)

```bash
# copy this folder to the server, then:
sudo bash scripts/install.sh
```

It installs Node if needed, puts DreamGate in `/opt/dreamgate`, generates an admin
token, installs a `systemd` service, starts it, and opens the port in `ufw` if active.

Logs: `journalctl -u dreamgate -f`

## Add a server (two ways)

**Edit the file** (`/opt/dreamgate/routes.json`) — changes apply within a second:

```json
{
  "default": null,
  "routes": [
    { "name": "Survival", "host": "survival.dreamnodes.cloud", "backend": "34.131.69.55:25565", "proxyProtocol": true },
    { "name": "Skyblock", "host": "skyblock.dreamnodes.cloud", "backend": "34.131.69.55:25566", "proxyProtocol": true }
  ]
}
```

**Or the admin API** (token from `config.json`, bound to localhost):

```bash
curl -X POST http://127.0.0.1:8090/api/routes \
  -H "Authorization: Bearer <DG_ADMIN_TOKEN>" -H 'Content-Type: application/json' \
  -d '{"name":"Creative","host":"creative.dreamnodes.cloud","backend":"34.131.69.55:25567","proxyProtocol":true}'

curl http://127.0.0.1:8090/api/routes   -H "Authorization: Bearer <token>"   # list
curl -X DELETE http://127.0.0.1:8090/api/routes/creative.dreamnodes.cloud -H "Authorization: Bearer <token>"
curl http://127.0.0.1:8090/api/status   -H "Authorization: Bearer <token>"   # live stats
```

## Route by port (and IP)

A route can match any mix of **domain**, **port** and **IP** (the front VPS IP/port the
player connected to). Leave out what you don't need — at least one is required.

```bash
# anyone joining 2.27.157.201:25570 -> skyblock server, whatever they typed
curl -X POST http://127.0.0.1:8090/api/routes -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Skyblock","port":25570,"backend":"34.131.69.55:25566","proxyProtocol":true}'

# only for players who joined a specific front IP on 25565 (multi-IP VPS)
  -d '{"name":"VIP","ip":"2.27.157.202","port":25565,"backend":"34.131.69.55:25567"}'

# delete by its match
curl -X DELETE "http://127.0.0.1:8090/api/routes?port=25570" -H "Authorization: Bearer <token>"
curl -X DELETE "http://127.0.0.1:8090/api/routes?ip=2.27.157.202&port=25565" -H "Authorization: Bearer <token>"
```

DreamGate starts listening on a route's port by itself and stops when no route uses it.
`GET /api/status` lists every port and whether it is `listening` or in `error` (for
example "port already in use by another program" — another service holds it).

**Which route wins** when several match: port > IP > exact domain > `*.` wildcard > any
domain. So `25570 + survival.x` beats `25570` alone, which beats a domain-only `survival.x`.

**Open new ports in every firewall in front of the VPS** — the provider's firewall panel
and `ufw` if it's on (`ufw allow 25570/tcp`). DreamGate can't do that part for you.

The admin API port (8090) can't be used as a player port.

## Hosting: every port to the same port

For a hosting node, one route covers every customer server. Anyone joining
`<front IP>:25585` reaches `node:25585`, anyone joining `:36076` reaches `node:36076`:

```bash
curl -X POST http://127.0.0.1:8090/api/routes -H "Authorization: Bearer <token>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Node 1","port":"25500-40000","backend":"34.131.69.55","mode":"any","udp":true,"proxyProtocol":false}'
```

- **`port`** can be a range (up to 20,000 ports per route, 30,000 in total). DreamGate opens
  every port in it — about 1 s and ~95 MB for 14,500 ports.
- **`backend` without a port** means "the same port the player joined on".
- **`"mode": "any"`** also forwards non-Minecraft TCP on those ports (Dynmap/BlueMap web maps,
  Votifier, plugin APIs) as plain TCP. Minecraft connections still get kick messages and
  domain routing.
- **`"udp": true`** also forwards UDP on the same ports — Bedrock players via Geyser and
  Simple Voice Chat. Each player address gets a session to the same port on the node.
  UDP routes match by port only (UDP has no domain).
- **`"udpProxyProtocol": true`** sends Bedrock players' real IP to Geyser: the first
  datagram of each Bedrock session gets a PROXY v2 (UDP) header. Only RakNet (Bedrock)
  traffic gets it, so Simple Voice Chat on the same ports is unaffected. On each Geyser,
  list the gateway IP in `advanced` → `bedrock` → `haproxy-protocol-whitelisted-ips`
  (older Geyser: `bedrock.enable-proxy-protocol: true` + `proxy-protocol-whitelisted-ips`).
  Without that, Bedrock players can't join that server. Without the option, Geyser sees
  the gateway IP for everyone. A session only stays open once the backend answers, sessions are capped per IP
  (40) and in total (20,000), so junk from spoofed sources expires within seconds.
- **`proxyProtocol`** on a range applies to *every* Minecraft server in it: each must have
  `proxy-protocol: true`, or it can't be joined. Raw TCP never gets a PROXY header.
- Priority: an exact port route beats a domain route, which beats a range. So you can still
  give `survival.dreamnodes.cloud` its own server, or carve single ports out of the range.
- Ports another program holds (e.g. Velocity on 25565) are reported as busy and retried
  every minute.
- Linux picks ports for its own outgoing connections from 32768–60999 by default. If your
  range overlaps that, move it above the range so the two don't collide (the DreamNodes
  control panel does this for you when you save the route):
  `echo "net.ipv4.ip_local_port_range = 40001 65000" > /etc/sysctl.d/99-dreamgate.conf && sysctl -p /etc/sysctl.d/99-dreamgate.conf`
- Big ranges need a high open-file limit: the service uses `LimitNOFILE=1048576`.

## DNS

Point every player-facing domain at the **front VPS** IP (the protected one), DNS only
(grey cloud in Cloudflare):

```
survival.dreamnodes.cloud  →  <front VPS IP>
skyblock.dreamnodes.cloud  →  <front VPS IP>
```

Players then just join `survival.dreamnodes.cloud` — no port needed, because all
servers share port 25565 and DreamGate tells them apart by the domain.

## IMPORTANT: turn on PROXY protocol at each backend

If a route has `"proxyProtocol": true`, the **backend Minecraft server must expect it**,
or every connection to it fails. On Paper/Purpur, in `config/paper-global.yml`:

```yaml
proxies:
  proxy-protocol: true
```

Also bind that server's allocation to `0.0.0.0` in Pterodactyl, and restart it. Test one
server before switching them all. If a backend can't do PROXY protocol, set
`"proxyProtocol": false` for it (players still connect, but that backend sees the gateway's
IP instead of the real player IP).

## Lock the backends down

So attackers can't skip the gateway and hit a backend directly, allow each backend's
Minecraft port **only from the gateway's IP** (plus your admin IP), in the backend's
firewall. The gateway's outbound connections come from the front VPS IP.

## Limits (be honest about these)

- **UDP is per route** (`"udp": true`, port routes only). Real IP over UDP is Bedrock-only
  (Geyser); other UDP (voice chat) reaches the backend from the gateway IP.
  During a DDoS, UDP replies from the backends arrive at the gateway as inbound UDP — if
  the protection in front of the VPS filters UDP hard (as it did for WireGuard), Bedrock
  and voice chat suffer first; Java/TCP is unaffected.
- **The gateway is a single point of failure** until you run a second one on another
  protected IP with DNS failover.
- **It is not DDoS protection by itself.** It relies on the protected network in front of
  it. If that network blocks inbound traffic to the front IP during an attack, DreamGate
  can't receive players either. Run it behind protection you've confirmed holds up.
- It forwards the connection; it is not a full Velocity (no plugin messages, no server
  switching once in-game). Each domain = one backend.

## Config reference (`config.json`, or `DG_*` env vars)

| Key | Env | Default | Meaning |
| --- | --- | --- | --- |
| listenHost | DG_LISTEN_HOST | 0.0.0.0 | interface for players |
| listenPort | DG_LISTEN_PORT | 25565 | player port |
| routesFile | DG_ROUTES_FILE | ./routes.json | route table (hot-reloaded) |
| adminHost | DG_ADMIN_HOST | 127.0.0.1 | admin API bind (keep on localhost) |
| adminPort | DG_ADMIN_PORT | 8090 | admin API port |
| adminToken | DG_ADMIN_TOKEN | (unset) | 16+ chars enables the admin API |
| kickMessage | DG_KICK_MESSAGE | … | message for an unknown domain |
| logLevel | DG_LOG_LEVEL | info | info / verbose / quiet |

## Test

```bash
npm test   # spins up fake backends + clients, checks routing, PROXY header, hot reload
```
