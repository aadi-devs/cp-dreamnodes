# DreamNodes Control

A private web panel for DreamNodes infrastructure work.

**Feature 1: one-click Pterodactyl Panel + Wings.** Enter a fresh VPS's IP, SSH username and root password, plus your domain, and press **Install**. When it finishes, you open your domain, log in, and can create servers straight away. Nothing is left to do by hand.

What it does:

1. **Connects** over SSH, checks the server and uploads the installer.
2. **Points your domain** (optional): with a Cloudflare API token, it creates or updates the A records for the panel and node domains, set to DNS only (grey cloud). Without a token, the installer waits up to 5 minutes for you to add the records yourself.
3. **Installs** PHP 8.3, MariaDB, Redis, Nginx, Composer and the latest Pterodactyl Panel. It creates the database, environment, migrations and eggs, the admin user, queue worker and cron job.
4. **Configures** the panel name (for example "DreamNodes") and the timezone, and optionally email (SMTP) for password resets.
5. **Turns on HTTPS** with Let's Encrypt. This is switched on automatically when you enter a domain, and certificates renew by themselves.
6. **Installs** Docker and the latest Wings. It creates the location, node and port allocations, writes the Wings config, starts Wings and checks that it responds.
7. **Pre-downloads** the Minecraft Java images in the background, so your first server starts quickly.
8. **Runs a go-live check** from outside: it opens the panel URL and the node's port 8080 like a browser would. If something is blocked (often the VPS provider's firewall), it tells you exactly which port to open.
9. **Shows the results**: panel URL, admin login, node details and database password, saved in the install history.

While it runs you see each step and the live installer output.

**Auto-protect (Network → Protection → Overview).** Turn it on once and every server is kept behind DreamGate without clicks. A small timer on the gateway asks the panel every 2 minutes to run these steps:

- **Adopt** a node whose port range is already routed by hand on the gateway.
- **Protect** every server no route reaches yet, with exact-port routes to its node. A port that another node already uses on that gateway is reported, not forced.
- **Show customers the gateway's name**, e.g. `aegis.dreamnodes.cloud`, through Pterodactyl IP aliases. Unused allocations in protected ranges get it too, so new servers start with the right address. This needs the panel server picked on the Credentials page.
- **Fix configs** through the Client API: Paper `proxy-protocol`, Velocity `haproxy-protocol` and the Geyser whitelist. Vanilla, Fabric and plain Spigot servers get Java real IP off instead, so players can always join. A server is restarted only when players couldn't join it as it was. Backends behind a customer's own Velocity are listed for a human and never changed.

**Preview** shows what a run would do without changing anything. **Run now** runs it at once. The last run's actions are shown on the card.

**DreamGate (Network → DreamGate).** One protected VPS in front of all your Minecraft servers. DreamGate (in [`dreamgate/`](dreamgate/)) reads which domain, port and IP a player joined with, and forwards them to the right backend server with their real IP (PROXY protocol). From the page you can:

- **Add a gateway:** pick an existing WireGuard tunnel hub (uses its stored key, so no password is needed) or enter a VPS IP and root password. DreamGate is installed if it's missing, or connected as it is if it's already there.
- **Manage routes:** domain, port **or port range**, front IP, or any combination → the backend `ip:port`, or just the IP to keep the same port (e.g. `25500-40000 → 34.131.69.55`: every port goes to the same port on that node). "Minecraft + any TCP" also carries customers' web maps and Votifier. Tick UDP to also carry Bedrock (Geyser) and Simple Voice Chat. Each route shows the exact address players type. Saving applies instantly. A new port opens by itself, and `ufw` is opened for it if active.
- **Watch it live:** players connected, joins routed and rejected, per-port status (a port taken by another program shows up red), and the service log. "Log every join" turns on a line per player.
- **Update DreamGate** with one button when the panel ships a newer version. Config and routes are kept.

Everything goes over SSH. DreamGate's admin API stays bound to `127.0.0.1` on the server and its token never leaves it.

### Cloudflare token

In Cloudflare go to My Profile → API Tokens → Create Token → "Edit zone DNS" template, and allow it for your zone. The token needs **Zone → DNS → Edit** and **Zone → Zone → Read**. It is used once per install and never saved.

**Feature 2: WireGuard tunnels (retired).** DreamNodes uses DreamGate only now. The Tunnels page shows in the menu only while a hub is left to remove; new hubs and nodes can no longer be added from the page. What it did:

- **Hub (one click):** enter the protected VPS's IP and root password. It installs WireGuard (interface `dntun`, tunnel network `10.66.0.0/24`), turns on forwarding and lists the hub's public IPs.
- **Connect node (one click):** enter a node's IP and root password and choose what it gets from the hub:
  - **Dedicated IP:** every port on one of the hub's extra IPs goes to that node.
  - **Port forwards:** a TCP and/or UDP port range on a hub IP (for example `25565–25600`), so one IP can serve several nodes.
- Players connect to the hub IP and **keep their real IP addresses** (no SNAT). The node answers through the tunnel using policy routing and connection marks. Its own internet access and SSH are untouched, and it works with Docker/Wings published ports.
- Edit forwards, see online status and traffic, and remove nodes or hubs from the page.
- The hub's SSH port and WireGuard port are never forwarded. The hub's main IP can only have port ranges forwarded, not all ports.
- The panel installs its own SSH key on each server (stored encrypted with AES-256-GCM), so later changes don't need the root password. WireGuard private keys stay on their own servers.

On a Pterodactyl node behind the tunnel, create allocations on IP `0.0.0.0` (or the node's tunnel IP), with the alias set to the hub IP players use.

## How it works

Nothing has to stay connected during the 8–15 minute install, so it runs fine on Vercel:

1. **Install request** (a few seconds): the site connects over SSH, uploads the installer plus a small reporter script, sets up DNS, starts both detached on the VPS and disconnects.
2. **Reporter**: every few seconds the reporter on the VPS sends new installer output back to `/api/report/<job>`, signed with a one-time token. If the site is unreachable for a while, it keeps retrying and resends from where it stopped. When it finishes it deletes its own folder, including the token.
3. **Browser**: polls the job, showing the steps and live output.
4. **Storage**: the install history is saved in Supabase (a private `control` schema) on Vercel, or in `./data` when you run the site yourself.

## Requirements

**Target VPS:**
- A fresh install of Ubuntu 22.04 / 24.04 or Debian 11 / 12
- KVM or a dedicated server (not OpenVZ or LXC)
- At least 1 GB RAM and 8 GB free disk
- Root access, or a sudo user
- Outbound HTTPS, so it can report progress back to the site

## Deploy on Vercel

The site is an Express app (`server.js`). Vercel hosts it as a function, and `public/` is served by Vercel's CDN.

Environment variables:

| Variable | What it is |
| --- | --- |
| `ADMIN_PASSWORD` | Password to sign in to the panel |
| `SUPABASE_URL` | `https://<project>.supabase.co` |
| `SUPABASE_ANON_KEY` | The project's anon/publishable key |
| `CP_DB_SECRET` | Secret the database functions check (its SHA-256 is stored in `control.config`) |
| `ENCRYPTION_KEY` | Encrypts the SSH keys the panel keeps for tunnel servers. Don't change it later, or the stored keys can't be read. |
| `PUBLIC_URL` | *Optional.* The URL the VPS reports to. Defaults to the production domain. |

Set the function timeout to 300 seconds (Project → Settings → Functions). Tunnel setup runs inside a single request and installs packages, which can take a minute or two.

The database setup is in `supabase/control_schema.sql`. Apply it once and insert the secret's hash:

```sql
insert into control.config (k, v) values ('api_secret_sha256', encode(extensions.digest('<CP_DB_SECRET>', 'sha256'), 'hex'));
```

## Run it yourself instead

```bash
cp .env.example .env        # set ADMIN_PASSWORD (Supabase settings are optional)
npm install --omit=dev
npm start                   # → http://localhost:3000, history stored in ./data
```

On your own PC the site follows each install over SSH, so the VPS doesn't need to reach your PC (no public URL needed). Keep the PC on until the install finishes. If you host it on a public server, setting `PUBLIC_URL` switches to the report-back mode used on Vercel.

## Security notes

- The VPS root password is used only during the install request and is never stored or logged. The Cloudflare token is handled the same way.
- The generated admin and database passwords are saved with the job so you can find them again later. In Supabase they live in a schema the public API cannot read, reachable only through functions that check `CP_DB_SECRET`.
- Secrets are masked (`••••••••`) in the live log. The installer's own log on the VPS (`/var/log/dreamnodes-install-<id>.log`) is readable by root only.
- Sign-in uses one password (`ADMIN_PASSWORD`) and signed HttpOnly cookies.
- Progress reports need a random per-install token. Only its hash is stored.

## Run the installer by hand

`scripts/install-pterodactyl.sh` also works on its own. Create a config file and run:

```bash
cat > /root/dn.env <<'EOF'
PANEL_FQDN='panel.example.com'
NODE_FQDN=''
USE_SSL='1'
ADMIN_EMAIL='admin@example.com'
ADMIN_USER='admin'
ADMIN_PASS='ChangeMe123'
DB_PASS='a-long-random-string'
TIMEZONE='Asia/Kolkata'
LOCATION_SHORT='in-1'
LOCATION_LONG='India'
NODE_NAME='Node-1'
PORT_START='25565'
PORT_END='25600'
EOF
bash install-pterodactyl.sh /root/dn.env   # deletes the config file once it has read it
```

## Notes

- Email (SMTP) is not set up. To send password-reset emails, run `php artisan p:environment:mail` in `/var/www/pterodactyl`.
- If `ufw` is active, the installer opens 80, 443, 8080, 2022, your SSH port and the allocation range. If `ufw` is off, it leaves the firewall alone.
- The installer refuses to run on a server that already has `/var/www/pterodactyl/.env`, so it can't overwrite a live panel.

## Project layout

```
server.js                       Express app: auth, API, progress reports
lib/jobs.js                     Start an install, process reports, go-live check, server probe
lib/store.js                    Supabase or local-file job storage
lib/ssh.js, lib/cloudflare.js   SSH and Cloudflare DNS helpers
lib/validate.js                 Form validation
lib/wireguard.js                WireGuard hub/node setup, forwarding rules, status
lib/dreamgate.js                DreamGate install/update, routes and live state over SSH
dreamgate/                      DreamGate itself (the gateway app, its installer and tests)
lib/secretbox.js                Encryption for stored SSH keys
scripts/wg-*.sh                 WireGuard hub setup, node setup and apply scripts
scripts/install-pterodactyl.sh  The installer that runs on the VPS
scripts/reporter.sh             Sends installer output back to the site
lib/scripts.generated.js        Scripts + DreamGate bundled for serverless (`npm run build` after editing scripts/ or dreamgate/)
supabase/control_schema.sql     Database schema and functions
public/                         Web UI
```
