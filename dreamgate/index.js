'use strict';
// DreamGate — hostname-routing Minecraft Java gateway.
// Run on the DDoS-protected front VPS. Players connect to one port; each domain
// is forwarded to its own backend server over outbound TCP.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { RouteTable } = require('./lib/routes');
const { Gateway } = require('./lib/gateway');
const { createAdminServer } = require('./lib/admin');

// ---- config: config.json next to this file, overridable by env ----
let cfg = {};
try {
  cfg = JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));
} catch {
  /* use defaults/env */
}
const CONF = {
  listenHost: process.env.DG_LISTEN_HOST || cfg.listenHost || '0.0.0.0',
  listenPort: Number(process.env.DG_LISTEN_PORT || cfg.listenPort || 25565),
  routesFile: process.env.DG_ROUTES_FILE || cfg.routesFile || path.join(__dirname, 'routes.json'),
  adminHost: process.env.DG_ADMIN_HOST || cfg.adminHost || '127.0.0.1',
  adminPort: Number(process.env.DG_ADMIN_PORT || cfg.adminPort || 8090),
  adminToken: process.env.DG_ADMIN_TOKEN || cfg.adminToken || '',
  kickMessage: process.env.DG_KICK_MESSAGE || cfg.kickMessage || 'This server address is not set up here.',
  logLevel: process.env.DG_LOG_LEVEL || cfg.logLevel || 'info', // info | verbose | quiet
};

const ts = () => new Date().toISOString().replace('T', ' ').slice(0, 19);
const QUIET = CONF.logLevel === 'quiet';
const VERBOSE = CONF.logLevel === 'verbose';
function log(kind, msg) {
  if (QUIET && kind !== 'error') return;
  if (kind === 'route' && !VERBOSE) return; // per-connection noise only in verbose
  console.log(`${ts()} [${kind}] ${msg}`);
}

const routes = new RouteTable(CONF.routesFile);
routes.on('reload', (i) => log('info', `routes loaded: ${i.count} route(s)${i.hasDefault ? ' + default' : ''}`));
routes.on('warn', (m) => log('warn', m));
routes.on('error', (e) => log('error', e.message));

const gateway = new Gateway(routes, { kickMessage: CONF.kickMessage, log });
// Extra player ports come from routes that set "port"; they open/close live.
const reservedPorts = [CONF.adminPort];
const syncPorts = () => {
  gateway.syncPorts(routes.listenPorts(), { reserved: reservedPorts });
  gateway.syncUdpPorts(routes.udpPorts());
};
gateway.listen(CONF.listenPort, CONF.listenHost, () => {
  log('info', `gateway listening on ${CONF.listenHost}:${CONF.listenPort}`);
  log('info', `routes loaded: ${routes.list().length} route(s)${routes.default ? ' + default' : ''}`);
  syncPorts();
});
routes.on('reload', syncPorts);
let mainUp = false;
gateway.server.once('listening', () => (mainUp = true));
gateway.server.on('error', (e) => {
  if (!mainUp) {
    // could not open the main port at startup: nothing to serve, let systemd retry
    log('error', `cannot bind ${CONF.listenHost}:${CONF.listenPort}: ${e.message}`);
    process.exit(1);
  }
  // a runtime error on the main port must not take every player down
  log('error', `main port ${CONF.listenPort}: ${e.code || e.message}`);
});

// If something unexpected does crash the process, say so clearly in the log first.
// A restart drops every player, so one stray error must not cause one. Log it and keep
// going; only restart if errors pile up (something is truly broken).
let crashTimes = [];
process.on('uncaughtException', (e) => {
  const now = Date.now();
  crashTimes = crashTimes.filter((t) => now - t < 60000).concat(now);
  if (crashTimes.length > 20) {
    log('error', `CRASH x${crashTimes.length} in a minute, restarting: ${e && e.stack ? e.stack : e}`);
    process.exit(1);
  }
  log('error', `CRASH (caught, players kept): ${e && e.stack ? e.stack : e}`);
});

// Admin API (optional — only if a token is set)
if (CONF.adminToken && CONF.adminToken.length >= 16) {
  const admin = createAdminServer(routes, gateway, { token: CONF.adminToken, reservedPorts });
  admin.listen(CONF.adminPort, CONF.adminHost, () => {
    log('info', `admin API on ${CONF.adminHost}:${CONF.adminPort}`);
  });
  admin.on('error', (e) => log('error', `admin API: ${e.message}`));
} else {
  log('info', 'admin API disabled (set a DG_ADMIN_TOKEN of 16+ chars to enable live route management)');
}

// periodic stats line so operators see life in the log
if (!QUIET) {
  setInterval(() => {
    const s = gateway.stats;
    log('info', `stats: active ${s.active}, routed ${s.routed}, rejected ${s.rejected}, accepted ${s.accepted}, drops ${s.drops || 0}`);
  }, 60000).unref();
}

process.on('SIGTERM', () => gateway.close(() => process.exit(0)));
process.on('SIGINT', () => gateway.close(() => process.exit(0)));

// expose a helper for first-run token generation
if (process.argv[2] === 'gen-token') {
  console.log(crypto.randomBytes(24).toString('base64url'));
  process.exit(0);
}
