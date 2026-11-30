#!/usr/bin/env bash
# =============================================================================
#  DreamNodes Control — one-click Pterodactyl Panel + Wings installer
#
#  Usage:  bash install-pterodactyl.sh /path/to/config.env
#
#  Uploaded and run by DreamNodes Control over SSH. It can also be run by hand:
#  create a config file with the variables listed under "Config" and pass it in.
#
#  Supported: Ubuntu 22.04 / 24.04, Debian 11 / 12 (x86_64 or arm64, KVM/dedicated)
#
#  Output protocol (parsed by the control panel, still readable by humans):
#    ::step::<id>::start|ok|skip|fail
#    ::result::<key>=<value>
#    ::warn::<message>
#    ::error::<message>
#    ::done::<exit code>
# =============================================================================
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
export COMPOSER_ALLOW_SUPERUSER=1

CONF="${1:?Pass the config file as the first argument}"
# shellcheck source=/dev/null
source "$CONF"
rm -f "$CONF"   # it holds passwords; nothing needs it after this point

# ---- Config (defaults) ------------------------------------------------------
PANEL_FQDN="${PANEL_FQDN:-}"          # empty = serve the panel on the server IP over HTTP
NODE_FQDN="${NODE_FQDN:-}"            # empty = same as PANEL_FQDN (or the IP)
USE_SSL="${USE_SSL:-0}"               # 1 = Let's Encrypt certificates (needs domains)
ADMIN_EMAIL="${ADMIN_EMAIL:?ADMIN_EMAIL is required}"
ADMIN_USER="${ADMIN_USER:?ADMIN_USER is required}"
ADMIN_PASS="${ADMIN_PASS:?ADMIN_PASS is required}"
ADMIN_FIRST="${ADMIN_FIRST:-Admin}"
ADMIN_LAST="${ADMIN_LAST:-User}"
DB_PASS="${DB_PASS:?DB_PASS is required}"
TIMEZONE="${TIMEZONE:-UTC}"
LOCATION_SHORT="${LOCATION_SHORT:-main}"
LOCATION_LONG="${LOCATION_LONG:-Main location}"
NODE_NAME="${NODE_NAME:-Node-1}"
PORT_START="${PORT_START:-25565}"
PORT_END="${PORT_END:-25600}"
NODE_MEMORY="${NODE_MEMORY:-0}"       # MB, 0 = auto-detect
NODE_DISK="${NODE_DISK:-0}"           # MB, 0 = auto-detect
SKIP_DNS_CHECK="${SKIP_DNS_CHECK:-0}"
SSH_PORT="${SSH_PORT:-22}"
COMPANY_NAME="${COMPANY_NAME:-Pterodactyl}"   # panel name shown in the browser
SMTP_HOST="${SMTP_HOST:-}"            # empty = leave email unconfigured
SMTP_PORT="${SMTP_PORT:-587}"
SMTP_USER="${SMTP_USER:-}"
SMTP_PASS="${SMTP_PASS:-}"
SMTP_ENC="${SMTP_ENC:-tls}"
MAIL_FROM="${MAIL_FROM:-}"
PREPULL_IMAGES="${PREPULL_IMAGES:-1}" # 1 = download Minecraft Java images in the background at the end
PHP_VER="8.3"
PANEL_DIR="/var/www/pterodactyl"

# ---- Helpers ----------------------------------------------------------------
CURRENT_STEP=""
step()   { CURRENT_STEP="$1"; echo; echo "::step::$1::start"; }
ok()     { echo "::step::$CURRENT_STEP::ok"; CURRENT_STEP=""; }
skip()   { echo "::step::$1::skip"; }
result() { echo "::result::$1=$2"; }
warn()   { echo "::warn::$*"; }
die()    { echo "::error::$*"; exit 1; }
log()    { echo "→ $*"; }

ERR_REPORTED=0
on_err() {
  local code=$? line=$1 cmd=$2
  if [[ $ERR_REPORTED -eq 0 ]]; then
    ERR_REPORTED=1
    echo "::error::Command failed with exit code $code (line $line): $cmd"
  fi
}
on_exit() {
  local code=$?
  if [[ $code -ne 0 && -n "$CURRENT_STEP" ]]; then echo "::step::$CURRENT_STEP::fail"; fi
  echo "::done::$code"
}
trap 'on_err $LINENO "$BASH_COMMAND"' ERR
trap on_exit EXIT

apt_get() {
  apt-get -q -y -o DPkg::Lock::Timeout=600 -o Dpkg::Progress-Fancy=0 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
}

set_env() {   # set_env KEY VALUE  — edit the panel .env in place
  local key=$1 val=$2 file="$PANEL_DIR/.env"
  if grep -q "^${key}=" "$file"; then
    sed -i "s|^${key}=.*|${key}=${val}|" "$file"
  else
    echo "${key}=${val}" >> "$file"
  fi
}

set_env_q() {   # set_env_q KEY VALUE — quoted value, safe for any characters
  local key=$1 val=$2 file="$PANEL_DIR/.env" tmp
  val=${val//\\/\\\\}; val=${val//\"/\\\"}; val=${val//\$/\\\$}
  tmp="$(mktemp)"
  grep -v "^${key}=" "$file" > "$tmp" || true
  printf '%s="%s"\n' "$key" "$val" >> "$tmp"
  cat "$tmp" > "$file" && rm -f "$tmp"
}

resolve_a() {   # public A record as seen by Cloudflare/Google DNS, falling back to the system resolver
  local fqdn=$1 ip=""
  for ns in 1.1.1.1 8.8.8.8; do
    ip="$(dig +short +time=3 +tries=1 A "$fqdn" @"$ns" 2>/dev/null | grep -E '^[0-9.]+$' | tail -1 || true)"
    [[ -n "$ip" ]] && break
  done
  [[ -n "$ip" ]] || ip="$(getent ahostsv4 "$fqdn" | awk 'NR==1{print $1}' || true)"
  echo "$ip"
}

sql()  { mysql -u root -N -B "$@"; }

# =============================================================================
step preflight
# =============================================================================
[[ $EUID -eq 0 ]] || die "The installer must run as root (or through sudo)."

# shellcheck source=/dev/null
. /etc/os-release
OS="$ID"; OS_VER="$VERSION_ID"; CODENAME="${VERSION_CODENAME:-}"
case "$OS:$OS_VER" in
  ubuntu:22.04|ubuntu:24.04|debian:11|debian:12) log "Operating system: $PRETTY_NAME" ;;
  *) die "Unsupported operating system: ${PRETTY_NAME:-unknown}. Reinstall the VPS with Ubuntu 22.04/24.04 or Debian 11/12." ;;
esac

case "$(uname -m)" in
  x86_64)  WINGS_ARCH=amd64 ;;
  aarch64) WINGS_ARCH=arm64 ;;
  *) die "Unsupported CPU architecture: $(uname -m) (Wings needs x86_64 or arm64)." ;;
esac
log "Architecture: $(uname -m)"

VIRT="$(systemd-detect-virt 2>/dev/null || true)"
case "$VIRT" in
  openvz|lxc|lxc-libvirt) die "This VPS uses $VIRT virtualisation. Docker (required by Wings) does not run there — use a KVM VPS or dedicated server." ;;
esac
log "Virtualisation: ${VIRT:-none}"

if [[ -f "$PANEL_DIR/.env" ]]; then
  die "Pterodactyl is already installed in $PANEL_DIR. This one-click installer only runs on a fresh VPS — reinstall the OS first."
fi

if command -v ss >/dev/null 2>&1; then
  for p in 80 443; do
    holder="$(ss -H -ltnp "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*' | head -1 | sed 's/users:(("//' || true)"
    if [[ -n "$holder" && "$holder" != "nginx" ]]; then
      die "Port $p is already used by '$holder'. Stop or remove it (e.g. apache2) and try again."
    fi
  done
fi

if [[ "$USE_SSL" == "1" && -z "$PANEL_FQDN" ]]; then
  die "SSL needs a panel domain. Enter one, or turn SSL off to use the IP address."
fi

MEM_MB="$(free -m | awk '/^Mem:/{print $2}')"
DISK_MB="$(df -m --output=avail / | tail -1 | tr -d ' ')"
log "Memory: ${MEM_MB} MB  •  Free disk on /: ${DISK_MB} MB"
(( MEM_MB >= 900 ))  || die "At least 1 GB RAM is required (found ${MEM_MB} MB)."
(( DISK_MB >= 8000 )) || die "At least 8 GB free disk is required (found ${DISK_MB} MB)."

# Small VPS: add swap so composer and docker pulls don't get OOM-killed.
if (( MEM_MB < 2048 )) && [[ "$(swapon --show --noheadings | wc -l)" -eq 0 ]]; then
  log "Low memory — creating a 2 GB swap file"
  fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

log "Installing base tools"
apt_get update
apt_get install curl ca-certificates gnupg lsb-release openssl tar unzip git cron iproute2 dnsutils

PUBLIC_IP="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
[[ -n "$PUBLIC_IP" ]] || PUBLIC_IP="$(hostname -I | awk '{print $1}')"
log "Public IPv4: $PUBLIC_IP"

# Allocation IP: must be bound on this machine. Behind 1:1 NAT, use 0.0.0.0 and alias the public IP.
if ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -qx "$PUBLIC_IP"; then
  ALLOC_IP="$PUBLIC_IP"; ALLOC_ALIAS=""
else
  ALLOC_IP="0.0.0.0"; ALLOC_ALIAS="$PUBLIC_IP"
  warn "Public IP $PUBLIC_IP is not on a local interface (NAT). Allocations will bind 0.0.0.0 with alias $PUBLIC_IP."
fi

[[ -n "$NODE_FQDN" ]] || NODE_FQDN="${PANEL_FQDN:-$PUBLIC_IP}"
PANEL_HOST="${PANEL_FQDN:-$PUBLIC_IP}"

if [[ "$USE_SSL" == "1" ]]; then
  SCHEME="https"
  for fqdn in $(printf '%s\n' "$PANEL_FQDN" "$NODE_FQDN" | sort -u); do
    resolved=""
    # New records can take a little while to show up — wait up to 5 minutes.
    for attempt in $(seq 1 30); do
      resolved="$(resolve_a "$fqdn")"
      [[ "$resolved" == "$PUBLIC_IP" ]] && break
      [[ "$SKIP_DNS_CHECK" == "1" ]] && break
      (( attempt == 1 )) && log "Waiting for $fqdn to point to $PUBLIC_IP (currently: ${resolved:-no record}) …"
      (( attempt % 6 == 0 )) && log "Still waiting for DNS: $fqdn → ${resolved:-no record}"
      sleep 10
    done
    if [[ "$resolved" != "$PUBLIC_IP" ]]; then
      msg="$fqdn resolves to '${resolved:-nothing}', not this server ($PUBLIC_IP). Create an A record pointing to $PUBLIC_IP (in Cloudflare set it to DNS only / grey cloud), or add a Cloudflare API token so it is done for you, then retry."
      if [[ "$SKIP_DNS_CHECK" == "1" ]]; then warn "$msg (continuing because the DNS check is skipped)"; else die "$msg"; fi
    else
      log "DNS OK: $fqdn → $resolved"
    fi
  done
else
  SCHEME="http"
  if [[ "$NODE_FQDN" != "$PUBLIC_IP" ]] && ! [[ "$NODE_FQDN" =~ ^[0-9.]+$ ]]; then
    log "Node will use $NODE_FQDN over plain HTTP"
  fi
fi
PANEL_URL="${SCHEME}://${PANEL_HOST}"

# Node size
if (( NODE_MEMORY <= 0 )); then NODE_MEMORY=$(( MEM_MB - 1024 )); (( NODE_MEMORY >= 512 )) || NODE_MEMORY=512; fi
if (( NODE_DISK <= 0 ));  then NODE_DISK=$(( DISK_MB - 6144 ));  (( NODE_DISK >= 2048 )) || NODE_DISK=2048; fi
log "Node capacity: ${NODE_MEMORY} MB RAM, ${NODE_DISK} MB disk"
ok

# =============================================================================
step deps
# =============================================================================
if [[ "$OS" == "ubuntu" ]]; then
  apt_get install software-properties-common apt-transport-https
  LC_ALL=C.UTF-8 add-apt-repository -y ppa:ondrej/php
else
  curl -fsSLo /tmp/debsuryorg-archive-keyring.deb https://packages.sury.org/debsuryorg-archive-keyring.deb
  dpkg -i /tmp/debsuryorg-archive-keyring.deb >/dev/null
  rm -f /tmp/debsuryorg-archive-keyring.deb
  echo "deb [signed-by=/usr/share/keyrings/debsuryorg-archive-keyring.gpg] https://packages.sury.org/php/ ${CODENAME} main" \
    > /etc/apt/sources.list.d/php.list
fi
apt_get update
apt_get install "php${PHP_VER}-fpm" "php${PHP_VER}-cli" "php${PHP_VER}-common" "php${PHP_VER}-gd" "php${PHP_VER}-mysql" \
  "php${PHP_VER}-mbstring" "php${PHP_VER}-bcmath" "php${PHP_VER}-xml" "php${PHP_VER}-curl" "php${PHP_VER}-zip" \
  "php${PHP_VER}-intl" mariadb-server nginx redis-server

systemctl enable --now mariadb redis-server "php${PHP_VER}-fpm" nginx

if ! command -v composer >/dev/null 2>&1; then
  log "Installing Composer"
  curl -fsSL https://getcomposer.org/installer -o /tmp/composer-setup.php
  php /tmp/composer-setup.php --quiet --install-dir=/usr/local/bin --filename=composer
  rm -f /tmp/composer-setup.php
fi
log "$(php -v | head -1)"
ok

# =============================================================================
step database
# =============================================================================
mysql -u root <<SQL
CREATE USER IF NOT EXISTS 'pterodactyl'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'pterodactyl'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE DATABASE IF NOT EXISTS panel;
GRANT ALL PRIVILEGES ON panel.* TO 'pterodactyl'@'127.0.0.1' WITH GRANT OPTION;
FLUSH PRIVILEGES;
SQL
log "Database 'panel' and user 'pterodactyl' ready"
ok

# =============================================================================
step panel
# =============================================================================
mkdir -p "$PANEL_DIR"
cd "$PANEL_DIR"
log "Downloading the latest Pterodactyl Panel release"
curl -fsSLo panel.tar.gz https://github.com/pterodactyl/panel/releases/latest/download/panel.tar.gz
tar -xzf panel.tar.gz
rm -f panel.tar.gz
chmod -R 755 storage/* bootstrap/cache/
cp .env.example .env
log "Installing PHP dependencies (takes a few minutes)"
composer install --no-dev --optimize-autoloader --no-interaction --no-progress
php artisan key:generate --force
PANEL_VERSION="$(grep -oP "'version'\s*=>\s*'\K[^']+" config/app.php || echo unknown)"
log "Panel version: $PANEL_VERSION"
ok

# =============================================================================
step configure
# =============================================================================
cd "$PANEL_DIR"
php artisan p:environment:setup -n --new-salt \
  --author="$ADMIN_EMAIL" --url="$PANEL_URL" --timezone="$TIMEZONE" \
  --cache=redis --session=redis --queue=redis \
  --redis-host=127.0.0.1 --redis-port=6379 \
  --settings-ui=true --telemetry=false
php artisan p:environment:database -n \
  --host=127.0.0.1 --port=3306 --database=panel --username=pterodactyl --password="$DB_PASS"
# Make sure the values we depend on are exactly right.
set_env APP_URL "$PANEL_URL"
set_env APP_TIMEZONE "$TIMEZONE"
set_env REDIS_PASSWORD null
set_env_q APP_NAME "$COMPANY_NAME"
set_env_q MAIL_FROM_ADDRESS "${MAIL_FROM:-$ADMIN_EMAIL}"
set_env_q MAIL_FROM_NAME "$COMPANY_NAME"
if [[ -n "$SMTP_HOST" ]]; then
  log "Configuring email (SMTP via $SMTP_HOST:$SMTP_PORT)"
  set_env MAIL_MAILER smtp
  set_env MAIL_DRIVER smtp
  set_env_q MAIL_HOST "$SMTP_HOST"
  set_env MAIL_PORT "$SMTP_PORT"
  set_env_q MAIL_USERNAME "$SMTP_USER"
  set_env_q MAIL_PASSWORD "$SMTP_PASS"
  if [[ -n "$SMTP_ENC" ]]; then set_env MAIL_ENCRYPTION "$SMTP_ENC"; else set_env MAIL_ENCRYPTION null; fi
  [[ -n "${PANEL_FQDN}" ]] && set_env MAIL_EHLO_DOMAIN "$PANEL_FQDN"
else
  log "No SMTP server given — email stays unconfigured (password-reset emails won't send)"
fi
log "Running database migrations and seeding eggs"
php artisan migrate --seed --force
log "Setting panel name to '$COMPANY_NAME'"
sql panel -e "DELETE FROM settings WHERE \`key\`='settings::app:name'; INSERT INTO settings (\`key\`, value) VALUES ('settings::app:name', '${COMPANY_NAME}');"
php artisan config:clear >/dev/null
log "Creating admin user '$ADMIN_USER'"
php artisan p:user:make -n --email="$ADMIN_EMAIL" --username="$ADMIN_USER" \
  --name-first="$ADMIN_FIRST" --name-last="$ADMIN_LAST" --password="$ADMIN_PASS" --admin=1
chown -R www-data:www-data "$PANEL_DIR"

# Scheduler (cron)
( crontab -l 2>/dev/null | grep -v 'pterodactyl/artisan schedule:run' || true
  echo "* * * * * php $PANEL_DIR/artisan schedule:run >> /dev/null 2>&1" ) | crontab -

# Queue worker
cat > /etc/systemd/system/pteroq.service <<UNIT
# Pterodactyl Queue Worker File
[Unit]
Description=Pterodactyl Queue Worker
After=redis-server.service

[Service]
User=www-data
Group=www-data
Restart=always
ExecStart=/usr/bin/php ${PANEL_DIR}/artisan queue:work --queue=high,standard,low --sleep=3 --tries=3
StartLimitInterval=180
StartLimitBurst=30
RestartSec=5s

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now pteroq.service
ok

# =============================================================================
step webserver
# =============================================================================
rm -f /etc/nginx/sites-enabled/default
PHP_SOCK="/run/php/php${PHP_VER}-fpm.sock"

if [[ "$USE_SSL" == "1" ]]; then
  apt_get install certbot
  systemctl stop nginx
  log "Requesting Let's Encrypt certificate for $PANEL_FQDN"
  certbot certonly --standalone --non-interactive --agree-tos -m "$ADMIN_EMAIL" \
    --cert-name "$PANEL_FQDN" -d "$PANEL_FQDN" \
    --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx" \
    --deploy-hook "systemctl restart wings || true"
  if [[ "$NODE_FQDN" != "$PANEL_FQDN" ]]; then
    log "Requesting Let's Encrypt certificate for $NODE_FQDN"
    certbot certonly --standalone --non-interactive --agree-tos -m "$ADMIN_EMAIL" \
      --cert-name "$NODE_FQDN" -d "$NODE_FQDN" \
      --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx" \
      --deploy-hook "systemctl restart wings || true"
  fi
  cat > /etc/nginx/sites-available/pterodactyl.conf <<'NGINX'
server_tokens off;

server {
    listen 80;
    server_name __DOMAIN__;
    return 301 https://$server_name$request_uri;
}

server {
    listen 443 ssl http2;
    server_name __DOMAIN__;

    root /var/www/pterodactyl/public;
    index index.php;

    access_log /var/log/nginx/pterodactyl.app-access.log;
    error_log  /var/log/nginx/pterodactyl.app-error.log error;

    client_max_body_size 100m;
    client_body_timeout 120s;
    sendfile off;

    ssl_certificate /etc/letsencrypt/live/__DOMAIN__/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/__DOMAIN__/privkey.pem;
    ssl_session_cache shared:SSL:10m;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";
    ssl_prefer_server_ciphers on;

    add_header X-Content-Type-Options nosniff;
    add_header X-XSS-Protection "1; mode=block";
    add_header X-Robots-Tag none;
    add_header Content-Security-Policy "frame-ancestors 'self'";
    add_header X-Frame-Options DENY;
    add_header Referrer-Policy same-origin;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_pass unix:__PHPSOCK__;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param PHP_VALUE "upload_max_filesize = 100M \n post_max_size=100M";
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTP_PROXY "";
        fastcgi_intercept_errors off;
        fastcgi_buffer_size 16k;
        fastcgi_buffers 4 16k;
        fastcgi_connect_timeout 300;
        fastcgi_send_timeout 300;
        fastcgi_read_timeout 300;
    }

    location ~ /\.ht {
        deny all;
    }
}
NGINX
  sed -i "s|__DOMAIN__|${PANEL_FQDN}|g; s|__PHPSOCK__|${PHP_SOCK}|g" /etc/nginx/sites-available/pterodactyl.conf
else
  cat > /etc/nginx/sites-available/pterodactyl.conf <<'NGINX'
server_tokens off;

server {
    listen 80 default_server;
    server_name __DOMAIN__;

    root /var/www/pterodactyl/public;
    index index.html index.htm index.php;
    charset utf-8;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location = /favicon.ico { access_log off; log_not_found off; }
    location = /robots.txt  { access_log off; log_not_found off; }

    access_log off;
    error_log  /var/log/nginx/pterodactyl.app-error.log error;

    client_max_body_size 100m;
    client_body_timeout 120s;
    sendfile off;

    location ~ \.php$ {
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_pass unix:__PHPSOCK__;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param PHP_VALUE "upload_max_filesize = 100M \n post_max_size=100M";
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param HTTP_PROXY "";
        fastcgi_intercept_errors off;
        fastcgi_buffer_size 16k;
        fastcgi_buffers 4 16k;
        fastcgi_connect_timeout 300;
        fastcgi_send_timeout 300;
        fastcgi_read_timeout 300;
    }

    location ~ /\.ht {
        deny all;
    }
}
NGINX
  NGINX_NAME="${PANEL_FQDN:-_}"
  sed -i "s|__DOMAIN__|${NGINX_NAME}|g; s|__PHPSOCK__|${PHP_SOCK}|g" /etc/nginx/sites-available/pterodactyl.conf
fi
ln -sf /etc/nginx/sites-available/pterodactyl.conf /etc/nginx/sites-enabled/pterodactyl.conf
nginx -t
systemctl restart nginx
log "Panel is served at $PANEL_URL"
ok

# =============================================================================
step wings
# =============================================================================
if ! command -v docker >/dev/null 2>&1; then
  log "Installing Docker"
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  CHANNEL=stable sh /tmp/get-docker.sh
  rm -f /tmp/get-docker.sh
else
  log "Docker already installed: $(docker --version)"
fi
systemctl enable --now docker

mkdir -p /etc/pterodactyl /var/lib/pterodactyl/volumes
log "Downloading the latest Wings release ($WINGS_ARCH)"
curl -fsSL -o /usr/local/bin/wings "https://github.com/pterodactyl/wings/releases/latest/download/wings_linux_${WINGS_ARCH}"
chmod u+x /usr/local/bin/wings
WINGS_VERSION="$(/usr/local/bin/wings --version 2>/dev/null | grep -oE 'v[0-9][^ ]*' | head -1 || echo unknown)"
log "Wings version: $WINGS_VERSION"

cat > /etc/systemd/system/wings.service <<'UNIT'
[Unit]
Description=Pterodactyl Wings Daemon
After=docker.service
Requires=docker.service
PartOf=docker.service

[Service]
User=root
WorkingDirectory=/etc/pterodactyl
LimitNOFILE=4096
PIDFile=/var/run/wings/daemon.pid
ExecStart=/usr/local/bin/wings
Restart=on-failure
StartLimitInterval=180
StartLimitBurst=30
RestartSec=5s

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
ok

# =============================================================================
step node
# =============================================================================
cd "$PANEL_DIR"
log "Creating location '$LOCATION_SHORT'"
php artisan p:location:make -n --short="$LOCATION_SHORT" --long="$LOCATION_LONG"
LOCATION_ID="$(sql panel -e "SELECT id FROM locations WHERE short='${LOCATION_SHORT}' ORDER BY id DESC LIMIT 1")"
[[ -n "$LOCATION_ID" ]] || die "Could not find the location that was just created."

log "Creating node '$NODE_NAME' ($SCHEME://$NODE_FQDN:8080)"
php artisan p:node:make -n \
  --name="$NODE_NAME" --description="Installed by DreamNodes Control" \
  --locationId="$LOCATION_ID" --fqdn="$NODE_FQDN" --public=1 --scheme="$SCHEME" \
  --proxy=0 --maintenance=0 \
  --maxMemory="$NODE_MEMORY" --overallocateMemory=0 \
  --maxDisk="$NODE_DISK" --overallocateDisk=0 \
  --uploadSize=100 --daemonListeningPort=8080 --daemonSFTPPort=2022 \
  --daemonBase=/var/lib/pterodactyl/volumes
NODE_ID="$(sql panel -e "SELECT id FROM nodes WHERE name='${NODE_NAME}' ORDER BY id DESC LIMIT 1")"
[[ -n "$NODE_ID" ]] || die "Could not find the node that was just created."

log "Adding allocations ${ALLOC_IP}:${PORT_START}-${PORT_END}"
ALIAS_SQL="NULL"; [[ -n "$ALLOC_ALIAS" ]] && ALIAS_SQL="'${ALLOC_ALIAS}'"
VALUES=""
for (( port=PORT_START; port<=PORT_END; port++ )); do
  VALUES+="${VALUES:+,}(${NODE_ID},'${ALLOC_IP}',${ALIAS_SQL},${port},NOW(),NOW())"
done
sql panel -e "INSERT IGNORE INTO allocations (node_id, ip, ip_alias, port, created_at, updated_at) VALUES ${VALUES};"

log "Writing Wings configuration"
php artisan p:node:configuration "$NODE_ID" > /etc/pterodactyl/config.yml
chmod 600 /etc/pterodactyl/config.yml

systemctl enable --now wings
log "Waiting for Wings to come online"
WINGS_UP=0
for _ in $(seq 1 30); do
  code="$(curl -sk -o /dev/null -w '%{http_code}' "${SCHEME}://127.0.0.1:8080/api/system" || true)"
  if [[ "$code" == "401" || "$code" == "200" ]]; then WINGS_UP=1; break; fi
  sleep 2
done
if [[ $WINGS_UP -eq 1 ]]; then
  log "Wings is running and answering on port 8080"
else
  journalctl -u wings -n 30 --no-pager || true
  die "Wings did not start. The last log lines are shown above."
fi

# Firewall — only touch it if ufw is already active.
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  log "ufw is active — opening panel, Wings and game ports"
  ufw allow "${SSH_PORT}/tcp" >/dev/null
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw allow 8080/tcp >/dev/null
  ufw allow 2022/tcp >/dev/null
  ufw allow "${PORT_START}:${PORT_END}/tcp" >/dev/null
  ufw allow "${PORT_START}:${PORT_END}/udp" >/dev/null
fi

if [[ "$PREPULL_IMAGES" == "1" ]]; then
  log "Downloading Minecraft Java images in the background so the first server starts fast"
  setsid nohup bash -c 'for t in java_21 java_17; do docker pull -q ghcr.io/pterodactyl/yolks:$t; done; docker pull -q ghcr.io/pterodactyl/installers:alpine' \
    > /var/log/dreamnodes-image-pull.log 2>&1 < /dev/null &
fi
ok

# =============================================================================
step finish
# =============================================================================
result panel_url "$PANEL_URL"
result panel_version "$PANEL_VERSION"
result wings_version "$WINGS_VERSION"
result admin_user "$ADMIN_USER"
result admin_email "$ADMIN_EMAIL"
result node_id "$NODE_ID"
result node_fqdn "$NODE_FQDN"
result node_scheme "$SCHEME"
result node_memory "$NODE_MEMORY"
result node_disk "$NODE_DISK"
result allocations "${ALLOC_ALIAS:-$ALLOC_IP}:${PORT_START}-${PORT_END}"
result public_ip "$PUBLIC_IP"
log "All done — Pterodactyl Panel and Wings are installed and connected."
ok
