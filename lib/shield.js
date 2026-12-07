'use strict';
// Protection: one-click DDoS protection for Pterodactyl nodes and single servers, built on
// DreamGate. The panel keeps the desired state (which node or server is protected, through
// which gateway, with which real-IP settings) and makes everything match it:
//
//   • DreamGate routes on the gateway (a range for a node, exact ports for a server)
//   • the node's firewall: only the shield (and the node itself) may reach the game ports
//   • Pterodactyl allocation IP aliases, so customers see the shield IP, not the node's
//   • each server's own real-IP settings (Paper / Velocity / Geyser), read and fixed
//     through the Pterodactyl Client API
//
// Moving a node or server to another gateway brings the new route up first and only then
// takes the old one down, so players are never left without a path.

const dns = require('dns').promises;
const ssh = require('./ssh');
const box = require('./secretbox');
const wg = require('./wireguard');
const dg = require('./dreamgate');
const ptero = require('./ptero');
const cfg = require('./shield-config');
const guide = require('./shield-guide');
const { routeKey, normPorts, portText } = require('../dreamgate/lib/routes');

const { UserError } = wg;
const META = 'sh_meta';
const NODES = 'sh_nodes';
const SERVERS = 'sh_servers';
const LOG = 'sh_log';
const LOG_KEEP = 300;
const PANEL_DIR_RE = /^\/[A-Za-z0-9._/-]{1,120}$/;
const PRIVATE4 = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'];
const PRIVATE6 = ['::1/128', 'fe80::/10', 'fc00::/7'];

// ---------------------------------------------------------------------------
// settings & connections
// ---------------------------------------------------------------------------
async function getSettings(store) {
  return (await store.kvGet(META, 'settings')) || {};
}

const tail = (enc) => {
  try {
    const k = box.decrypt(enc);
    return k ? `…${k.slice(-4)}` : null;
  } catch {
    return '(unreadable)';
  }
};

const hasPanelLogin = (s) => Boolean(s.panelRef || s.panelSsh);

function publicSettings(s) {
  return {
    pteroUrl: s.pteroUrl || '',
    appKey: s.appKey ? tail(s.appKey) : null,
    clientKey: s.clientKey ? tail(s.clientKey) : null,
    panelSsh: s.panelRef ? { ref: s.panelRef, host: s.panelHost || null, dir: s.panelDir || '/var/www/pterodactyl' } : s.panelSsh ? { host: s.panelSsh.host, sshPort: s.panelSsh.port, dir: s.panelSsh.dir } : null,
    autoAlias: s.autoAlias !== false,
    auto: { enabled: Boolean(s.auto && s.auto.enabled), gatewayId: (s.auto && s.auto.gatewayId) || null, fixConfigs: !(s.auto && s.auto.fixConfigs === false), timer: s.auto && s.auto.timer ? { gatewayId: s.auto.timer.gatewayId, url: s.auto.timer.url, at: s.auto.timer.at } : null, lastRun: (s.auto && s.auto.lastRun) || null },
    shownAs: s.shownAs || {},
    checkedAt: s.checkedAt || null,
  };
}

function clientFrom(s) {
  if (!s.pteroUrl || !s.appKey) return null;
  return ptero.client({ url: s.pteroUrl, appKey: box.decrypt(s.appKey), clientKey: s.clientKey ? box.decrypt(s.clientKey) : null });
}

async function pteroClient(store) {
  const c = clientFrom(await getSettings(store));
  if (!c) throw new UserError('Connect your Pterodactyl panel first (Protection → Connections).');
  return c;
}

/** Wrap Pterodactyl API errors as user-facing errors. */
async function viaPtero(fn) {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof ptero.PteroError) throw new UserError(e.message);
    throw e;
  }
}

async function saveConnection(store, body, log) {
  const s = await getSettings(store);
  const url = ptero.normUrl(body.pteroUrl || s.pteroUrl);
  const fields = {};
  if (!/^https?:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(url)) fields.pteroUrl = 'The panel address, like https://panel.dreamnodes.cloud';
  const appKey = String(body.appKey || '').trim();
  const clientKey = String(body.clientKey || '').trim();
  if (appKey && !/^ptla_[A-Za-z0-9]{20,}$/.test(appKey)) fields.appKey = 'An Application API key starts with ptla_';
  if (clientKey && !/^ptlc_[A-Za-z0-9]{20,}$/.test(clientKey)) fields.clientKey = 'A Client API key starts with ptlc_';
  if (!appKey && !s.appKey) fields.appKey = 'Paste an Application API key (Admin → Application API)';
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);

  const next = {
    ...s,
    pteroUrl: url,
    appKey: appKey ? box.encrypt(appKey) : s.appKey,
    clientKey: body.removeClientKey ? null : clientKey ? box.encrypt(clientKey) : s.clientKey || null,
  };
  log(`Checking ${url} …`);
  const t = await viaPtero(() => clientFrom(next).test());
  log(`Application API works: ${t.nodes} node(s), ${t.servers} server(s).`);
  if (t.clientKey) {
    log(`Client API works (account ${t.clientUser || '?'}${t.clientAdmin ? ', root admin' : ''}).`);
    if (!t.clientAdmin) log('WARNING: this Client key is not from a root admin, so it can only open that account’s own servers. Config checks on other servers will fail.');
  } else log('No Client API key: protection works, but server config checks and fixes are off until you add one.');
  next.checkedAt = new Date().toISOString();
  await store.kvPut(META, 'settings', next);
  await addLog(store, 'connection', 'Pterodactyl', `Connected to ${url}`);
  return publicSettings(next);
}

/** SSH to the machine running the Pterodactyl panel: used only to set allocation IP aliases. */
async function savePanelSsh(store, body, log) {
  const s = await getSettings(store);
  const { fields, creds } = wg.parseCreds(body);
  const dir = String(body.dir || '/var/www/pterodactyl').trim().replace(/\/+$/, '');
  if (!PANEL_DIR_RE.test(dir)) fields.dir = 'Folder like /var/www/pterodactyl';
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
  log(`Connecting to root@${creds.host}:${creds.port} …`);
  const conn = await wg.connectRoot(creds);
  let keys;
  try {
    const r = await ssh.exec(conn, `cd ${ssh.shq(dir)} 2>/dev/null && test -f artisan && command -v php >/dev/null && echo PANEL_OK`);
    if (!/PANEL_OK/.test(r.out)) throw new UserError(`No Pterodactyl panel in ${dir} on this server (or PHP is missing). Is this the machine running the panel?`, { dir: 'Panel folder not found here' });
    log(`Found the Pterodactyl panel in ${dir}.`);
    keys = await wg.installKey(conn, 'dreamnodes-protection-panel', log);
  } finally {
    conn.end();
  }
  s.panelSsh = { host: creds.host, port: creds.port, dir, sshKey: box.encrypt(keys.privateKey), sshPublicKey: keys.publicKey };
  await store.kvPut(META, 'settings', s);
  await addLog(store, 'connection', 'Panel server', `SSH to ${creds.host} saved (for IP aliases)`);
  return publicSettings(s);
}

/** What the Credentials page needs: the API settings and the Pterodactyl nodes with their linked login. */
async function credentialsInfo(store) {
  const s = await getSettings(store);
  const c = clientFrom(s);
  const profiles = await nodeProfiles(store);
  let nodes = [];
  let error = null;
  if (c) {
    try {
      nodes = await c.nodes();
    } catch (e) {
      error = e.message;
      nodes = Object.values(profiles).map((n) => ({ id: n.pteroId, name: n.name || `node ${n.pteroId}` }));
    }
  }
  return {
    pterodactyl: publicSettings(s),
    pterodactylError: error,
    nodes: nodes.map((n) => {
      const p = profiles[n.id] || {};
      return { id: n.id, name: n.name, fqdn: n.fqdn || null, address: p.address || null, login: p.credRef ? { ref: p.credRef } : p.ssh ? { host: p.ssh.host, legacy: true } : null, firewallOn: Boolean(p.firewall && p.protected) };
    }),
  };
}

/** Which saved server runs the Pterodactyl panel (for IP aliases). ref null = none. */
async function setPanelLogin(store, body, log) {
  const s = await getSettings(store);
  if (!body.ref) {
    delete s.panelRef;
    delete s.panelSsh;
    await store.kvPut(META, 'settings', s);
    log('No server is marked as the panel server any more.');
    return publicSettings(s);
  }
  const vault = require('./vault');
  const dir = String(body.dir || '/var/www/pterodactyl').trim().replace(/\/+$/, '');
  if (!PANEL_DIR_RE.test(dir)) throw new UserError('Folder like /var/www/pterodactyl', { dir: 'Folder like /var/www/pterodactyl' });
  const l = await vault.resolve(store, body.ref);
  const conn = await vault.connect(store, body.ref);
  try {
    const r = await ssh.exec(conn, `cd ${ssh.shq(dir)} 2>/dev/null && test -f artisan && command -v php >/dev/null && echo PANEL_OK`);
    if (!/PANEL_OK/.test(r.out)) throw new UserError(`No Pterodactyl panel in ${dir} on ${l.host}. Is this the machine running the panel?`);
  } finally {
    conn.end();
  }
  s.panelRef = body.ref;
  s.panelHost = l.host;
  s.panelDir = dir;
  delete s.panelSsh;
  await store.kvPut(META, 'settings', s);
  log(`${l.name} (${l.host}) is the panel server: IP aliases are set there.`);
  await addLog(store, 'connection', 'Panel server', `${l.host} marked as the Pterodactyl panel server`);
  return publicSettings(s);
}

/** Which saved server is a Pterodactyl node (for its firewall lock). ref null = none. */
async function setNodeLogin(store, nodeId, body, log) {
  nodeId = Number(nodeId);
  const n = (await store.kvGet(NODES, String(nodeId))) || { pteroId: nodeId };
  if (!body.ref) {
    if (n.firewall && n.protected) throw new UserError('Its firewall lock is on: switch the lock off on the Protection page first.');
    delete n.credRef;
    delete n.ssh;
    await saveNodeProf(store, n);
    log('Login unlinked from the node.');
    return publicNodeProf(n);
  }
  const vault = require('./vault');
  const l = await vault.resolve(store, body.ref);
  const conn = await vault.connect(store, body.ref);
  try {
    const r = await ssh.exec(conn, 'command -v iptables >/dev/null && echo IPT');
    if (!/IPT/.test(r.out)) throw new UserError(`iptables is not installed on ${l.host}, so the firewall lock can’t work there.`);
  } finally {
    conn.end();
  }
  if (body.name) n.name = n.name || body.name;
  n.credRef = body.ref;
  delete n.ssh;
  await saveNodeProf(store, n);
  log(`${l.name} (${l.host}) linked to Pterodactyl node ${n.name || nodeId}.`);
  return publicNodeProf(n);
}

async function removePanelSsh(store, log) {
  const s = await getSettings(store);
  if (s.panelSsh) {
    await removeKey(s.panelSsh, log);
    delete s.panelSsh;
    await store.kvPut(META, 'settings', s);
  }
  return publicSettings(s);
}

async function removeKey(target, log) {
  if (!target || !target.sshPublicKey) return;
  try {
    const conn = await ssh.connect({ host: target.host, port: target.port, username: 'root', privateKey: box.decrypt(target.sshKey) });
    try {
      await ssh.exec(conn, `f=~/.ssh/authorized_keys; [ -f $f ] && grep -vxF ${ssh.shq(target.sshPublicKey)} $f > $f.dn-tmp; [ -f $f.dn-tmp ] && cat $f.dn-tmp > $f; rm -f $f.dn-tmp`);
    } finally {
      conn.end();
    }
    log(`Removed the control panel SSH key from ${target.host}.`);
  } catch (e) {
    log(`Could not remove the SSH key from ${target.host} (${e.message}).`);
  }
}

// ---------------------------------------------------------------------------
// activity log
// ---------------------------------------------------------------------------
async function addLog(store, action, target, detail, ok = true) {
  const ts = Date.now();
  const id = `${ts}-${Math.random().toString(36).slice(2, 7)}`;
  await store.kvPut(LOG, id, { id, ts, action, target, detail, ok }).catch(() => {});
}
async function recentLog(store, n = 60) {
  const all = (await store.kvList(LOG).catch(() => [])).sort((a, b) => b.ts - a.ts);
  for (const old of all.slice(LOG_KEEP)) store.kvDelete(LOG, old.id).catch(() => {});
  return all.slice(0, n);
}

// ---------------------------------------------------------------------------
// gateways
// ---------------------------------------------------------------------------
/** id -> { id, name, ip } with the IP players reach the gateway on. */
async function gatewayMap(store) {
  const { gateways } = await dg.listGateways(store);
  const out = {};
  for (const g of gateways) {
    let ip = (g.hubIps && g.hubIps[0]) || g.host;
    if (!wg.RE.ipv4.test(ip)) ip = await dns.lookup(ip, { family: 4 }).then((r) => r.address).catch(() => g.host);
    out[g.id] = { id: g.id, name: g.name, ip, host: g.host };
  }
  return out;
}

// ---------------------------------------------------------------------------
// desired state (pure)
// ---------------------------------------------------------------------------
const bool = (v, d) => (v === undefined || v === null ? d : Boolean(v));
const inRange = (port, range) => {
  const r = range ? normPorts(range) : null;
  return Boolean(r && !Number.isNaN(r) && port >= r.from && port <= r.to);
};
const label = (s) => `⛨ ${s}`.slice(0, 40);

/** The DreamGate route that protects a whole node. */
function nodeRoute(n) {
  const r = { name: label(n.name || `node ${n.pteroId}`), port: n.range, backend: n.address, proxyProtocol: Boolean(n.javaRealIp) };
  if (n.anyTcp !== false) r.mode = 'any';
  if (n.udp !== false) {
    r.udp = true;
    if (n.bedrockRealIp) r.udpProxyProtocol = true;
  }
  return r;
}

/** Settings that apply to a server right now, or null if nothing protects it. */
function effective(server, node, prof) {
  prof = prof || {};
  if (prof.mode === 'own') {
    const address = prof.address || (node && node.address);
    if (!prof.gatewayId || !address) return null;
    return {
      via: 'own',
      gatewayId: prof.gatewayId,
      address,
      javaRealIp: bool(prof.javaRealIp, true),
      bedrockRealIp: bool(prof.bedrockRealIp, false),
      udp: bool(prof.udp, true),
      anyTcp: bool(prof.anyTcp, true),
    };
  }
  if (!node || !node.protected) return null;
  return {
    via: 'node',
    gatewayId: node.gatewayId,
    address: node.address,
    javaRealIp: bool(prof.javaRealIp, Boolean(node.javaRealIp)),
    bedrockRealIp: bool(prof.bedrockRealIp, Boolean(node.bedrockRealIp)),
    udp: node.udp !== false,
    anyTcp: node.anyTcp !== false,
  };
}

/** Exact-port routes a server needs on top of (or instead of) its node's range. */
function serverRoutes(server, node, prof) {
  const e = effective(server, node, prof);
  if (!e) return { gatewayId: null, routes: [] };
  const ports = [...new Set((server.allocations || []).map((a) => a.port))].sort((a, b) => a - b);
  const differs = node && (e.javaRealIp !== Boolean(node.javaRealIp) || e.bedrockRealIp !== Boolean(node.bedrockRealIp));
  const need = e.via === 'own' ? ports : ports.filter((p) => !inRange(p, node.range) || differs);
  const routes = need.map((port) => {
    const r = { name: label(server.name), port, backend: e.address, proxyProtocol: e.javaRealIp };
    if (e.anyTcp) r.mode = 'any';
    if (e.udp) {
      r.udp = true;
      if (e.bedrockRealIp) r.udpProxyProtocol = true;
    }
    return r;
  });
  return { gatewayId: e.gatewayId, routes };
}

const sameRoute = (a, b) =>
  a &&
  b &&
  routeKey(a) === routeKey(b) &&
  String(a.backend) === String(b.backend) &&
  Boolean(a.proxyProtocol) === Boolean(b.proxyProtocol) &&
  (a.mode || 'minecraft') === (b.mode || 'minecraft') &&
  Boolean(a.udp) === Boolean(b.udp) &&
  Boolean(a.udpProxyProtocol) === Boolean(b.udpProxyProtocol);

/** Firewall needs of one node: port specs to lock and gateway ids allowed in. */
function firewallNeeds(nodeId, node, servers, profiles) {
  const ports = [];
  const gws = new Set();
  if (node && node.protected) {
    const r = normPorts(node.range);
    ports.push(`${r.from}:${r.to}`);
    gws.add(node.gatewayId);
  }
  for (const s of servers.filter((x) => x.node === nodeId)) {
    const p = profiles[s.id];
    if (!p || p.mode !== 'own' || !p.gatewayId) continue;
    gws.add(p.gatewayId);
    for (const a of s.allocations) if (!(node && node.protected && inRange(a.port, node.range))) ports.push(String(a.port));
  }
  return { ports: [...new Set(ports)], gatewayIds: [...gws] };
}

/**
 * Shell script that locks the game ports to the allowed sources. Works with Docker
 * (Pterodactyl's Wings publishes ports through DNAT, which skips ufw and INPUT), so it hooks
 * DOCKER-USER too, matching on the port the player originally connected to.
 */
function firewallScript({ ports, allow4, remove = false }) {
  const q = (list) => list.join(' ');
  return `#!/bin/bash
# DreamNodes Protection firewall — written by DreamNodes Control. Edits here are overwritten.
# Only the shield gateways, private networks and this machine itself may reach these ports.
PORTS="${q(ports)}"
ALLOW4="${q(allow4)}"
PRIV4="${q(PRIVATE4)}"
PRIV6="${q(PRIVATE6)}"
MODE="\${1:-${remove ? 'remove' : 'apply'}}"
SELF4=$(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
fw() { # $1 = iptables | ip6tables, $2 = allowed sources
  local ipt=$1
  command -v "$ipt" >/dev/null || return 0
  for ch in INPUT DOCKER-USER; do
    while rule=$($ipt -w -S $ch 2>/dev/null | grep -m1 -- '-j DN-SHIELD'); do $ipt -w \${rule/#-A/-D} || break; done
  done
  $ipt -w -F DN-SHIELD 2>/dev/null; $ipt -w -X DN-SHIELD 2>/dev/null
  [ "$MODE" = remove ] && return 0
  $ipt -w -N DN-SHIELD
  for s in $2; do $ipt -w -A DN-SHIELD -s "$s" -j RETURN; done
  $ipt -w -A DN-SHIELD -j DROP
  $ipt -w -N DOCKER-USER 2>/dev/null || true
  for p in $PORTS; do for proto in tcp udp; do
    $ipt -w -I INPUT -p $proto -m conntrack --ctdir ORIGINAL --ctorigdstport $p -j DN-SHIELD
    $ipt -w -I DOCKER-USER -p $proto -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdstport $p -j DN-SHIELD
  done; done
}
set -e
fw iptables "$PRIV4 $SELF4 $ALLOW4"
fw ip6tables "$PRIV6"
if [ "$MODE" = remove ]; then echo "DN_FW_REMOVED"; else echo "DN_FW_OK $(iptables -w -S DN-SHIELD | grep -c RETURN) $(iptables -w -S INPUT | grep -c DN-SHIELD)"; fi
`;
}

const FW_DIR = '/etc/dreamnodes';
const FW_FILE = `${FW_DIR}/protection-fw.sh`;
const FW_UNIT = `[Unit]
Description=DreamNodes Protection firewall (only the shield may reach the game ports)
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${FW_FILE}
ExecStop=${FW_FILE} remove

[Install]
WantedBy=multi-user.target
`;

// ---------------------------------------------------------------------------
// live routes: what the gateways really do (manual routes included)
// ---------------------------------------------------------------------------
const CACHE = 'sh_cache';
const LIVE_TTL = 45 * 1000;

/** Every route on every gateway: { routes: [{ gatewayId, route }], errors: { gatewayId: message } } */
async function liveRoutes(store, gws, { fresh = false } = {}) {
  if (!fresh) {
    const c = await store.kvGet(CACHE, 'live').catch(() => null);
    if (c && Date.now() - c.at < LIVE_TTL && Object.keys(gws).every((id) => id in c.seen)) return c;
  }
  const out = { at: Date.now(), routes: [], errors: {}, seen: {} };
  await Promise.all(
    Object.keys(gws).map(async (id) => {
      out.seen[id] = true;
      try {
        for (const route of await dg.listRoutes(store, id)) out.routes.push({ gatewayId: id, route });
      } catch (e) {
        out.errors[id] = e.message;
      }
    })
  );
  await store.kvPut(CACHE, 'live', out).catch(() => {});
  return out;
}
const dropLiveCache = (store) => store.kvDelete(CACHE, 'live').catch(() => {});

/** backend of a live route -> { host, port|null } (port null = same port the player joined on) */
function liveBackend(r) {
  const b = String(r.backend || '');
  if (r.samePort) return { host: b, port: null };
  const m = b.match(/^(.*):(\d+)$/);
  return m ? { host: m[1].replace(/^\[|\]$/g, ''), port: Number(m[2]) } : { host: b, port: null };
}
const liveScore = (r) => {
  const pr = r.port != null ? normPorts(r.port) : null;
  return (pr && pr.from === pr.to ? 16 : 0) + (r.ip ? 8 : 0) + (r.host ? 4 : 0) + (pr && pr.from !== pr.to ? 1 : 0);
};
/** Does this live route deliver players to address:port? */
function targets(r, address, port) {
  const b = liveBackend(r);
  if (!address || b.host !== address) return false;
  return b.port === null ? inRange(port, r.port) : b.port === port;
}
/**
 * Live routes that really carry players to a server: per gateway, the most specific port route
 * (like DreamGate picks it) plus every domain route. -> { java: [...], udp: [...] }
 */
function liveFor(ports, address, live) {
  const java = [];
  const udp = [];
  const byGw = {};
  for (const x of live.routes) (byGw[x.gatewayId] = byGw[x.gatewayId] || []).push(x);
  for (const list of Object.values(byGw)) {
    for (const p of ports) {
      const hits = list.filter((x) => targets(x.route, address, p));
      const portOnly = hits.filter((x) => !x.route.host).sort((a, b) => liveScore(b.route) - liveScore(a.route));
      // a route matching the port the player joins on (same-port or this exact port) wins
      const direct = portOnly.filter((x) => x.route.port != null && inRange(p, x.route.port));
      const best = direct[0] || portOnly[0];
      if (best && !java.includes(best)) java.push(best);
      for (const h of hits.filter((x) => x.route.host)) if (!java.includes(h)) java.push(h);
      const u = list
        .filter((x) => x.route.udp && inRange(p, x.route.port) && liveBackend(x.route).host === address)
        .sort((a, b) => liveScore(b.route) - liveScore(a.route))[0];
      if (u && !udp.includes(u)) udp.push(u);
    }
  }
  return { java, udp };
}
function sends(list, key) {
  if (!list.length) return null;
  const v = list.map((x) => Boolean(x.route[key]));
  return v.every(Boolean) ? true : v.some(Boolean) ? 'mixed' : false;
}
const isPublicIp = (ip) =>
  wg.RE.ipv4.test(ip || '') && !/^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip);

/** The public IP DreamGate should forward to for each node: saved, from allocations, or from live routes. */
function guessAddresses(nodes, servers, live, gws, nodesP) {
  const gwIps = new Set(Object.values(gws).map((g) => g.ip));
  const out = {};
  for (const n of nodes) {
    const p = nodesP[n.id];
    if (p && p.address) {
      out[n.id] = { address: p.address, source: 'saved' };
      continue;
    }
    const onNode = servers.filter((s) => s.node === n.id);
    const allocIps = [...new Set(onNode.flatMap((s) => s.allocations.map((a) => a.ip)).filter((ip) => isPublicIp(ip) && !gwIps.has(ip)))];
    if (allocIps.length === 1) {
      out[n.id] = { address: allocIps[0], source: 'allocations' };
      continue;
    }
    const votes = {};
    for (const s of onNode) {
      for (const a of s.allocations) {
        const hosts = new Set();
        for (const x of live.routes) {
          const b = liveBackend(x.route);
          if ((b.port === null ? inRange(a.port, x.route.port) : b.port === a.port) && b.host) hosts.add(b.host);
        }
        for (const h of hosts) votes[h] = (votes[h] || 0) + 1;
      }
    }
    const ranked = Object.entries(votes).sort((a, b) => b[1] - a[1]);
    out[n.id] = ranked.length && (ranked.length === 1 || ranked[0][1] > ranked[1][1]) ? { address: ranked[0][0], source: 'routes' } : { address: null, source: null };
  }
  return out;
}

/** Resolve the addresses customers are shown (allocation alias or public IP) -> { host: [ips] } */
async function resolveJoinHosts(servers) {
  const hosts = new Set();
  for (const s of servers) for (const a of s.allocations) {
    if (a.alias) hosts.add(a.alias);
    else if (isPublicIp(a.ip)) hosts.add(a.ip);
  }
  const out = {};
  await Promise.all(
    [...hosts].map(async (h) => {
      if (wg.RE.ipv4.test(h)) return void (out[h] = [h]);
      const timeout = new Promise((r) => setTimeout(() => r(null), 3000));
      out[h] = await Promise.race([dns.resolve4(h).catch(() => dns.lookup(h, { family: 4, all: true }).then((l) => l.map((x) => x.address)).catch(() => null)), timeout]);
    })
  );
  return out;
}

/** What DreamGate really sends to a server, from the live routes. */
function liveWant(sv, address, live, gws) {
  const ports = sv.allocations.map((a) => a.port);
  const l = liveFor(ports, address, live);
  const j = sends(l.java, 'proxyProtocol');
  const b = sends(l.udp, 'udpProxyProtocol');
  const name = (x) => `${(gws[x.gatewayId] || { name: '?' }).name} route ${x.route.host || x.route.port}`;
  let conflict = null;
  if (j === 'mixed') {
    conflict = `Routes to this server disagree on Java real IP (${l.java.map((x) => `${name(x)}: ${x.route.proxyProtocol ? 'on' : 'off'}`).join(', ')}). The server can only expect one: make them match.`;
  }
  return {
    ports,
    covered: ports.filter((p) => l.java.some((x) => targets(x.route, address, p))).length,
    java: l.java,
    udp: l.udp,
    javaRealIp: j === true,
    bedrockRealIp: b === true,
    conflict,
    shieldIps: [...new Set([...l.java, ...l.udp].map((x) => gws[x.gatewayId] && gws[x.gatewayId].ip).filter(Boolean))],
    gatewayIds: [...new Set([...l.java, ...l.udp].map((x) => x.gatewayId))],
  };
}

// ---------------------------------------------------------------------------
// profiles
// ---------------------------------------------------------------------------
async function nodeProfiles(store) {
  const out = {};
  for (const n of await store.kvList(NODES)) out[n.pteroId] = n;
  return out;
}
async function serverProfiles(store) {
  const out = {};
  for (const s of await store.kvList(SERVERS)) out[s.pteroId] = s;
  return out;
}
const saveNodeProf = (store, n) => store.kvPut(NODES, String(n.pteroId), { ...n, updatedAt: new Date().toISOString() });
const saveServerProf = (store, s) => store.kvPut(SERVERS, String(s.pteroId), { ...s, updatedAt: new Date().toISOString() });

function publicNodeProf(n) {
  if (!n) return null;
  // eslint-disable-next-line no-unused-vars
  const { ssh: sshCfg, ...rest } = n;
  return { ...rest, ssh: sshCfg ? { host: sshCfg.host, sshPort: sshCfg.port } : rest.credRef ? { ref: rest.credRef } : null };
}

/** The widest same-port range route (made by hand on the DreamGate page) that sends players to this address. */
function detectedRange(live, gws, address) {
  if (!address) return null;
  const ranges = live.routes.filter((x) => x.route.samePort && !x.route.host && !x.route.ip && liveBackend(x.route).host === address && /-/.test(String(x.route.port)));
  const width = (x) => normPorts(x.route.port).to - normPorts(x.route.port).from;
  const best = ranges.sort((x, y) => width(y) - width(x))[0];
  return best ? { gatewayId: best.gatewayId, gatewayName: (gws[best.gatewayId] || {}).name, route: best.route } : null;
}

// ---------------------------------------------------------------------------
// overview
// ---------------------------------------------------------------------------
async function overview(store, { fresh = false } = {}) {
  const s = await getSettings(store);
  const [gws, nodesP, serversP, log] = await Promise.all([gatewayMap(store), nodeProfiles(store), serverProfiles(store), recentLog(store)]);
  const base = { settings: publicSettings(s), gateways: Object.values(gws), log, roles: cfg.ROLES, setups: guide.SETUPS };
  const c = clientFrom(s);
  if (!c) return { ...base, connected: false, nodes: [], servers: [], owners: [] };
  let nodes;
  let servers;
  let users;
  let live;
  try {
    [nodes, servers, users, live] = await Promise.all([c.nodes(), c.servers(), c.users().catch(() => []), liveRoutes(store, gws, { fresh })]);
  } catch (e) {
    return { ...base, connected: true, error: e.message, nodes: Object.values(nodesP).map((n) => ({ id: n.pteroId, name: n.name, profile: publicNodeProf(n), missing: true })), servers: [], owners: [] };
  }
  const addr = guessAddresses(nodes, servers, live, gws, nodesP);
  const joinIps = await resolveJoinHosts(servers);
  const gwIps = new Set(Object.values(gws).map((g) => g.ip));
  const aplan = aliasPlan({ servers, nodesP, gws, settings: s, live, addr, nodeIds: null });
  const shownHosts = await resolveJoinHosts(Object.keys(gws).map((id) => ({ allocations: [{ alias: shownFor(s, gws, id), ip: null }] })));
  const gatewayErrors = Object.entries(live.errors).map(([id, msg]) => `${(gws[id] || { name: id }).name}: ${msg}`);
  const outNodes = nodes.map((n) => {
    const p = nodesP[n.id];
    const want = p && p.protected ? nodeRoute(p) : null;
    const a = addr[n.id];
    // an existing range route (made by hand on the DreamGate page) that already covers this node
    const detected = !(p && p.protected) ? detectedRange(live, gws, a.address) : null;
    return {
      ...n,
      servers: servers.filter((x) => x.node === n.id).length,
      profile: publicNodeProf(p),
      address: a.address,
      addressSource: a.source,
      unprotectedAlias: (p && p.unprotectedAlias) || null,
      unprotectedGuess: guessUnprotectedAlias(servers, n.id, s, gws),
      detected,
      gateway: p && p.protected ? gws[p.gatewayId] || null : null,
      needsApply: Boolean(p && p.protected && (!p.applied || !sameRoute(p.applied.route, want) || p.applied.gatewayId !== p.gatewayId)),
    };
  });
  const outServers = servers.map((sv) => {
    const node = nodesP[sv.node];
    const prof = serversP[sv.id] || null;
    const e = effective(sv, node, prof);
    const want = serverRoutes(sv, node, prof);
    const applied = (prof && prof.applied) || [];
    const lw = liveWant(sv, addr[sv.node].address, live, gws);
    const inSync =
      applied.length === want.routes.length &&
      want.routes.every((r) => applied.some((x) => x.gatewayId === want.gatewayId && sameRoute(x.route, r)));
    const covered = lw.covered;
    // where customers are told to connect, and whether that is a gateway
    const shown = [...new Set(sv.allocations.map((a) => a.alias || (isPublicIp(a.ip) ? a.ip : null)).filter(Boolean))];
    const join = shown.map((h) => ({ host: h, ips: joinIps[h] || null, gateway: Boolean(joinIps[h] && joinIps[h].some((ip) => gwIps.has(ip))) }));
    const bypass = join.find((j) => j.ips && !j.gateway);
    const lc = prof && prof.lastCheck;
    let status = !sv.allocations.length ? 'off' : covered === sv.allocations.length ? 'protected' : covered ? 'partial' : 'off';
    let why = null;
    if (status !== 'off' && bypass) {
      status = 'bypassed';
      why = `Customers are shown ${bypass.host}, which points to ${bypass.ips.join(', ')}: not a gateway, so players skip the shield.`;
    } else if (status !== 'off' && lc && lc.javaOk === false && lc.software !== 'other') {
      status = 'bypassed';
      why = 'Its config refuses what the gateway sends, so players can’t be coming through the shield: it is reached some other way (or broken through the shield).';
    }
    return {
      id: sv.id,
      identifier: sv.identifier,
      name: sv.name,
      node: sv.node,
      user: sv.user,
      nodeName: (nodes.find((n) => n.id === sv.node) || {}).name || `#${sv.node}`,
      suspended: sv.suspended,
      ports: sv.allocations.map((a) => a.port),
      aliases: [...new Set(sv.allocations.map((a) => a.alias).filter(Boolean))],
      effective: e,
      managed: Boolean(e),
      live: { javaRealIp: lw.javaRealIp, bedrockRealIp: lw.bedrockRealIp, udp: lw.udp.length > 0, conflict: lw.conflict, gateways: lw.gatewayIds.map((id) => (gws[id] || { name: id }).name) },
      gateway: e ? gws[e.gatewayId] || null : lw.gatewayIds.length ? gws[lw.gatewayIds[0]] || null : null,
      status,
      why,
      join,
      aliasWant: [...new Set(aplan.perServer[sv.id] || [])],
      needsSync: Boolean(e) && !inSync,
      profile: prof && { savedSetup: prof.setup ? prof.setup.type : null, mode: prof.mode || 'inherit', javaRealIp: prof.javaRealIp ?? null, bedrockRealIp: prof.bedrockRealIp ?? null, role: prof.role || null, gatewayId: prof.gatewayId || null, address: prof.address || null, lastCheck: prof.lastCheck || null },
    };
  });
  const owners = [...new Set(servers.map((x) => x.user))].map((id) => {
    const u = users.find((x) => x.id === id);
    return { id, username: u ? u.username : `user #${id}`, email: u ? u.email : null, name: u ? [u.firstName, u.lastName].filter(Boolean).join(' ') : null, admin: Boolean(u && u.admin) };
  });
  const gatewaysOut = base.gateways.map((g) => {
    const name = shownFor(s, gws, g.id);
    const ips = shownHosts[name] || null;
    return { ...g, shownAs: (s.shownAs || {})[g.id] || null, shownResolves: ips, shownOk: Boolean(ips && ips.includes(g.ip)) };
  });
  return { ...base, gateways: gatewaysOut, connected: true, gatewayErrors, nodes: outNodes, servers: outServers, owners, aliasDrift: hasPanelLogin(s) ? aplan.drift : null };
}

// ---------------------------------------------------------------------------
// applying: routes
// ---------------------------------------------------------------------------
async function putRoute(store, gatewayId, route, log) {
  await dropLiveCache(store);
  await dg.saveRoute(store, gatewayId, route, (l) => log(`  ${l}`));
}
async function dropRoute(store, gatewayId, route, log, gwName = 'the gateway') {
  const q = {};
  for (const k of ['host', 'port', 'ip']) if (route[k]) q[k] = String(route[k]);
  await dropLiveCache(store);
  try {
    await dg.deleteRoute(store, gatewayId, q, () => {});
    log(`  Removed route ${route.port || route.host} from ${gwName}.`);
  } catch (e) {
    if (/already gone/i.test(e.message) || /Gateway not found/i.test(e.message)) return;
    throw e;
  }
}

/** Bring a server's exact-port routes in line with what it needs now. */
async function syncServerRoutes(store, server, node, prof, log, { force = false, gws = {} } = {}) {
  const want = serverRoutes(server, node, prof);
  const prev = prof.applied || [];
  for (const r of want.routes) {
    if (!force && prev.some((p) => p.gatewayId === want.gatewayId && sameRoute(p.route, r))) continue;
    log(`Route ${r.port} → ${r.backend} on gateway (Java real IP ${r.proxyProtocol ? 'on' : 'off'}${r.udp ? `, UDP${r.udpProxyProtocol ? ' + Bedrock real IP' : ''}` : ''})`);
    await putRoute(store, want.gatewayId, r, log);
  }
  for (const p of prev) {
    const kept = p.gatewayId === want.gatewayId && want.routes.some((r) => routeKey(r) === routeKey(p.route));
    if (!kept) await dropRoute(store, p.gatewayId, p.route, log, (gws[p.gatewayId] || {}).name);
  }
  prof.applied = want.routes.map((route) => ({ gatewayId: want.gatewayId, route }));
  return want;
}

// ---------------------------------------------------------------------------
// applying: firewall on the node
// ---------------------------------------------------------------------------
async function nodeConn(store, n) {
  if (n.credRef) return require('./vault').connect(store, n.credRef);
  if (!n.ssh) throw new UserError('Link this node to a saved server on the Credentials page first (needed for the firewall lock).');
  return ssh.connect({ host: n.ssh.host, port: n.ssh.port, username: 'root', privateKey: box.decrypt(n.ssh.sshKey) });
}

async function applyFirewall(store, nodeId, ctx, log, { extraGateways = [], forceRemove = false } = {}) {
  const n = ctx.nodesP[nodeId];
  if (!n || (!n.firewall && !forceRemove)) return;
  const need = firewallNeeds(nodeId, n, ctx.servers, ctx.serversP);
  const remove = forceRemove || !need.ports.length;
  const allow4 = [...new Set([...need.gatewayIds, ...extraGateways].map((id) => ctx.gws[id] && ctx.gws[id].ip).filter(Boolean))];
  if (!remove && !allow4.length) throw new UserError('No gateway IP known for the firewall allow-list — check the gateways page.');
  const conn = await nodeConn(store, n);
  try {
    const script = firewallScript({ ports: need.ports, allow4, remove });
    await ssh.exec(conn, `mkdir -p ${FW_DIR}`);
    await ssh.writeFile(conn, FW_FILE, script, 0o700);
    await ssh.writeFile(conn, '/etc/systemd/system/dreamnodes-protection.service', FW_UNIT, 0o644);
    const cmd = remove
      ? `${FW_FILE} remove; systemctl disable dreamnodes-protection >/dev/null 2>&1; rm -f /etc/systemd/system/dreamnodes-protection.service ${FW_FILE}; systemctl daemon-reload`
      : `systemctl daemon-reload && systemctl enable dreamnodes-protection >/dev/null 2>&1; ${FW_FILE}`;
    const r = await ssh.exec(conn, `bash -c ${ssh.shq(cmd)} 2>&1`);
    if (remove) {
      log(`Firewall lock removed from ${n.name} (nothing protected there any more).`);
    } else if (/DN_FW_OK/.test(r.out)) {
      log(`Firewall on ${n.name}: ${need.ports.join(', ')} (TCP+UDP) only from ${allow4.join(', ')} + private networks. Saved as a service, so it survives reboots.`);
    } else {
      throw new Error(`The firewall script failed on ${n.name}: ${r.out.trim().slice(-400)}`);
    }
  } finally {
    conn.end();
  }
}

async function setNodeSsh(store, nodeId, body, log) {
  const n = (await store.kvGet(NODES, String(nodeId))) || { pteroId: Number(nodeId) };
  const { fields, creds } = wg.parseCreds(body);
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
  log(`Connecting to root@${creds.host}:${creds.port} …`);
  const conn = await wg.connectRoot(creds);
  let keys;
  try {
    const r = await ssh.exec(conn, 'command -v iptables >/dev/null && echo IPT; iptables -m conntrack --help >/dev/null 2>&1 && echo CT; command -v docker >/dev/null && echo DOCKER');
    if (!/IPT/.test(r.out)) throw new UserError('iptables is not installed on this node, so the firewall lock can’t work here.');
    log(`iptables found${/DOCKER/.test(r.out) ? ', Docker found (Wings)' : ''}.`);
    keys = await wg.installKey(conn, `dreamnodes-protection-node-${nodeId}`, log);
  } finally {
    conn.end();
  }
  if (n.ssh) await removeKey(n.ssh, () => {});
  n.ssh = { host: creds.host, port: creds.port, sshKey: box.encrypt(keys.privateKey), sshPublicKey: keys.publicKey };
  await saveNodeProf(store, n);
  await addLog(store, 'node-ssh', n.name || `node ${nodeId}`, `SSH login saved (${creds.host})`);
  return publicNodeProf(n);
}

// ---------------------------------------------------------------------------
// applying: allocation IP aliases (on the panel server)
// ---------------------------------------------------------------------------
async function runTinker(store, php, log) {
  const s = await getSettings(store);
  if (!hasPanelLogin(s)) {
    log('  (IP aliases skipped: on the Credentials page, mark the server running the Pterodactyl panel.)');
    return null;
  }
  const dir = s.panelRef ? s.panelDir || '/var/www/pterodactyl' : s.panelSsh.dir;
  const conn = s.panelRef
    ? await require('./vault').connect(store, s.panelRef)
    : await ssh.connect({ host: s.panelSsh.host, port: s.panelSsh.port, username: 'root', privateKey: box.decrypt(s.panelSsh.sshKey) });
  try {
    const r = await ssh.exec(conn, `cd ${ssh.shq(dir)} && php artisan tinker --execute=${ssh.shq(php)} 2>&1`);
    const m = r.out.match(/DN_ROWS=(\d+)/);
    if (!m) throw new Error(`Setting IP aliases failed: ${r.out.trim().slice(-300)}`);
    return Number(m[1]);
  } finally {
    conn.end();
  }
}

async function aliasNode(store, nodeId, range, ip, log, onlyAlias = null) {
  const r = normPorts(range);
  const where = `->where("node_id", ${Number(nodeId)})->whereBetween("port", [${r.from}, ${r.to}])${onlyAlias ? `->where("ip_alias", ${JSON.stringify(onlyAlias)})` : ''}`;
  const n = await runTinker(store, `echo "DN_ROWS=".DB::table("allocations")${where}->update(["ip_alias" => ${ip ? JSON.stringify(ip) : 'null'}]);`, log);
  if (n !== null) log(ip ? `IP alias ${ip} set on ${n} allocation(s) in ${portText(r)} — customers now see the shield address.` : `Cleared the shield IP alias from ${n} allocation(s).`);
}

// ---------------------------------------------------------------------------
// IP aliases: what Pterodactyl shows customers, kept in line with protection
// protected port   -> the gateway's "shown as" name (e.g. aegis.dreamnodes.cloud)
// unprotected port -> the node's "shown when not protected" name (e.g. adv1.dreamnodes.cloud)
// ---------------------------------------------------------------------------
const hooks = { tinker: (store, php, log) => runTinker(store, php, log) };
const ALIAS_RE = (v) => wg.RE.ipv4.test(v) || wg.RE.host.test(v);
const shownFor = (settings, gws, gwId) => (settings.shownAs && settings.shownAs[gwId]) || (gws[gwId] && gws[gwId].ip) || null;

/** Most common alias on a node that isn't a gateway's: a good default for "shown when not protected". */
function guessUnprotectedAlias(servers, nodeId, settings, gws) {
  const gwNames = new Set(Object.keys(gws).map((id) => shownFor(settings, gws, id)));
  const counts = {};
  for (const s of servers.filter((x) => x.node === nodeId)) for (const a of s.allocations) if (a.alias && !gwNames.has(a.alias)) counts[a.alias] = (counts[a.alias] || 0) + 1;
  return (Object.entries(counts).sort((a, b) => b[1] - a[1])[0] || [null])[0];
}

/** Desired alias per allocation, and what has to change. Pure. */
function aliasPlan({ servers, nodesP, gws, settings, live, addr, nodeIds }) {
  const want = {}; // alias -> [allocation ids]
  const perServer = {};
  let drift = 0;
  for (const sv of servers) {
    if (nodeIds && !nodeIds.includes(sv.node)) continue;
    const node = nodesP[sv.node] || {};
    for (const a of sv.allocations) {
      const lw = liveFor([a.port], addr[sv.node] && addr[sv.node].address, live);
      const gw = lw.java[0] ? lw.java[0].gatewayId : lw.udp[0] ? lw.udp[0].gatewayId : null;
      const desired = gw ? shownFor(settings, gws, gw) : node.unprotectedAlias || null;
      if (!desired) continue;
      (perServer[sv.id] = perServer[sv.id] || []).push(desired);
      if (desired !== a.alias) {
        (want[desired] = want[desired] || []).push(a.id);
        drift++;
      }
    }
  }
  // allocations nobody uses yet: new servers get the right address from the start
  const spare = [];
  for (const n of Object.values(nodesP)) {
    if (nodeIds && !nodeIds.includes(n.pteroId)) continue;
    if (n.protected && n.applied && n.applied.route && n.applied.route.port) {
      const pr = normPorts(n.applied.route.port);
      const v = shownFor(settings, gws, n.applied.gatewayId);
      if (pr && !Number.isNaN(pr) && v) spare.push({ node: n.pteroId, from: pr.from, to: pr.to, alias: v });
    } else if (n.unprotectedAlias) spare.push({ node: n.pteroId, alias: n.unprotectedAlias, replace: Object.keys(gws).map((id) => shownFor(settings, gws, id)).filter(Boolean) });
  }
  const q = (v) => JSON.stringify(v);
  const lines = ['$n = 0;'];
  for (const [alias, ids] of Object.entries(want)) lines.push(`$n += DB::table("allocations")->whereIn("id", [${ids.map(Number).join(',')}])->update(["ip_alias" => ${q(alias)}]);`);
  for (const sp of spare) {
    if (sp.from != null) lines.push(`$n += DB::table("allocations")->where("node_id", ${Number(sp.node)})->whereNull("server_id")->whereBetween("port", [${sp.from}, ${sp.to}])->update(["ip_alias" => ${q(sp.alias)}]);`);
    else if (sp.replace.length) lines.push(`$n += DB::table("allocations")->where("node_id", ${Number(sp.node)})->whereNull("server_id")->whereIn("ip_alias", [${sp.replace.map(q).join(',')}])->update(["ip_alias" => ${q(sp.alias)}]);`);
  }
  lines.push('echo "DN_ROWS=".$n;');
  return { want, drift, spare, php: lines.join(' '), perServer };
}

/** Make every allocation show the right address. nodeIds: limit to these nodes. */
async function syncAliases(store, log, { nodeIds = null } = {}) {
  const settings = await getSettings(store);
  if (!hasPanelLogin(settings)) {
    log('IP aliases not changed: on the Credentials page, mark which server runs the Pterodactyl panel.');
    return { skipped: true };
  }
  const ctx = await loadCtx(store);
  const live = await liveRoutes(store, ctx.gws, { fresh: true });
  const addr = guessAddresses(ctx.nodes, ctx.servers, live, ctx.gws, ctx.nodesP);
  const plan = aliasPlan({ servers: ctx.servers, nodesP: ctx.nodesP, gws: ctx.gws, settings, live, addr, nodeIds });
  if (!plan.drift && !plan.spare.length) {
    log('IP aliases already right.');
    return { changed: 0 };
  }
  const n = await hooks.tinker(store, plan.php, log);
  for (const [alias, ids] of Object.entries(plan.want)) log(`${ids.length} allocation(s) now shown as ${alias}.`);
  if (plan.spare.length) log(`Unused allocations updated too, so new servers get the right address (${n} row(s) changed in total).`);
  await addLog(store, 'aliases', 'IP aliases', `${plan.drift} allocation(s) switched${Object.keys(plan.want).length ? `: ${Object.entries(plan.want).map(([a, ids]) => `${ids.length} → ${a}`).join(', ')}` : ''}`);
  return { changed: n };
}

/** After any protection change: aliases follow, if automatic aliases are on. */
async function autoAliases(store, log, nodeIds) {
  const settings = await getSettings(store);
  if (settings.autoAlias === false) return;
  try {
    await syncAliases(store, log, { nodeIds });
  } catch (e) {
    log(`WARNING: protection is applied, but the IP aliases couldn’t be updated (${e.message}). Use “Sync aliases” on the Connections tab.`);
  }
}

async function saveAliasSettings(store, body, log) {
  const s = await getSettings(store);
  const fields = {};
  const shownAs = {};
  for (const [id, v] of Object.entries(body.gateways || {})) {
    const h = String(v || '').trim().toLowerCase();
    if (h && !ALIAS_RE(h)) fields[`gw:${id}`] = 'A hostname like aegis.dreamnodes.cloud, or an IP';
    else if (h) shownAs[id] = h;
  }
  const nodes = {};
  for (const [id, v] of Object.entries(body.nodes || {})) {
    const h = String(v || '').trim().toLowerCase();
    if (h && !ALIAS_RE(h)) fields[`node:${id}`] = 'A hostname like adv1.dreamnodes.cloud, or an IP';
    else nodes[id] = h || null;
  }
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
  s.shownAs = shownAs;
  s.autoAlias = body.auto !== false;
  await store.kvPut(META, 'settings', s);
  for (const [id, h] of Object.entries(nodes)) {
    const n = (await store.kvGet(NODES, String(id))) || { pteroId: Number(id) };
    n.unprotectedAlias = h;
    await saveNodeProf(store, n);
  }
  log(`Saved. Protected servers are shown as ${Object.values(shownAs).join(', ') || 'their gateway IP'}; unprotected ones as their node’s address.`);
  if (s.autoAlias) await syncAliases(store, log);
  return publicSettings(s);
}

async function aliasAllocations(store, ids, ip, log, onlyAlias = null) {
  if (!ids.length) return;
  const where = `->whereIn("id", [${ids.map(Number).join(',')}])${onlyAlias ? `->where("ip_alias", ${JSON.stringify(onlyAlias)})` : ''}`;
  const n = await runTinker(store, `echo "DN_ROWS=".DB::table("allocations")${where}->update(["ip_alias" => ${ip ? JSON.stringify(ip) : 'null'}]);`, log);
  if (n !== null) log(ip ? `IP alias ${ip} set on ${n} allocation(s).` : `Cleared the IP alias from ${n} allocation(s).`);
}

// ---------------------------------------------------------------------------
// nodes
// ---------------------------------------------------------------------------
function validateNode(body, gws) {
  const fields = {};
  const address = String(body.address || '').trim();
  const range = String(body.range || '').trim();
  const pr = normPorts(range);
  if (!wg.RE.ipv4.test(address) && !wg.RE.host.test(address)) fields.address = 'The node’s public IP that DreamGate forwards to, e.g. 34.131.69.55';
  if (!body.gatewayId || !gws[body.gatewayId]) fields.gatewayId = 'Pick the gateway that protects this node';
  if (!pr || Number.isNaN(pr)) fields.range = 'A port range like 25500-40000 (at most 20000 ports)';
  else if (pr.from < 1024) fields.range = 'Start at 1024 or higher (lower ports are system services)';
  else if ([2022, 8080].some((p) => p >= pr.from && p <= pr.to)) fields.range = 'Leave out Wings’ ports 2022 and 8080';
  return { fields, address, range: pr && !Number.isNaN(pr) ? portText(pr) : range };
}

async function loadCtx(store) {
  const c = await pteroClient(store);
  const [gws, nodesP, serversP, nodes, servers] = await Promise.all([
    gatewayMap(store),
    nodeProfiles(store),
    serverProfiles(store),
    viaPtero(() => c.nodes()),
    viaPtero(() => c.servers()),
  ]);
  return { c, gws, nodesP, serversP, nodes, servers };
}

/** Protect a node (or change its settings / move it to another gateway). One click. */
async function protectNode(store, nodeId, body, log) {
  nodeId = Number(nodeId);
  const ctx = await loadCtx(store);
  const pn = ctx.nodes.find((n) => n.id === nodeId);
  if (!pn) throw new UserError('That node no longer exists in Pterodactyl.');
  const { fields, address, range } = validateNode(body, ctx.gws);
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);

  const prev = ctx.nodesP[nodeId] || { pteroId: nodeId };
  const old = prev.applied ? { ...prev.applied } : null;
  const n = {
    ...prev,
    pteroId: nodeId,
    name: pn.name,
    address,
    range,
    gatewayId: body.gatewayId,
    javaRealIp: Boolean(body.javaRealIp),
    udp: body.udp !== false,
    bedrockRealIp: Boolean(body.udp !== false && body.bedrockRealIp),
    anyTcp: body.anyTcp !== false,
    aliases: body.aliases !== false,
    firewall: Boolean(body.firewall),
    protected: true,
  };
  if (n.firewall && !n.ssh && !n.credRef) throw new UserError('The firewall lock needs a login for this node: link one on the Credentials page, or untick the lock.', { firewall: 'Link a login on the Credentials page first' });
  const gw = ctx.gws[n.gatewayId];
  const route = nodeRoute(n);
  const moving = old && old.gatewayId !== n.gatewayId;
  log(`${moving ? 'Moving' : 'Protecting'} node “${pn.name}”: ${range} → ${address} through ${gw.name} (${gw.ip}).`);

  // 1. new route first, so players always have a path
  log(`Route on ${gw.name}: ${range} → ${address}, same port (Java real IP ${n.javaRealIp ? 'on' : 'off'}, ${n.anyTcp ? 'any TCP, ' : ''}${n.udp ? `UDP${n.bedrockRealIp ? ' + Bedrock real IP' : ''}` : 'no UDP'})`);
  await putRoute(store, n.gatewayId, route, log);
  ctx.nodesP[nodeId] = n;

  // 2. servers on this node with their own exact-port routes follow the node
  for (const sv of ctx.servers.filter((x) => x.node === nodeId)) {
    const prof = ctx.serversP[sv.id];
    const want = serverRoutes(sv, n, prof);
    if (!want.routes.length && !(prof && prof.applied && prof.applied.length)) continue;
    const p = prof || { pteroId: sv.id, name: sv.name, mode: 'inherit' };
    log(`Server “${sv.name}”: ${want.routes.length} exact-port route(s).`);
    await syncServerRoutes(store, sv, n, p, log, { force: true, gws: ctx.gws });
    ctx.serversP[sv.id] = p;
    await saveServerProf(store, p);
  }

  // 3. firewall: allow the new gateway (and keep the old one until its route is gone)
  if (n.firewall) await applyFirewall(store, nodeId, ctx, log, { extraGateways: moving ? [old.gatewayId] : [] });

  // 4. what customers see in Pterodactyl

  // 5. old route last
  if (old && (old.gatewayId !== n.gatewayId || routeKey(old.route) !== routeKey(route))) {
    log(`Removing the old route ${old.route.port} from ${(ctx.gws[old.gatewayId] || { name: 'the old gateway' }).name}.`);
    await dropRoute(store, old.gatewayId, old.route, log, (ctx.gws[old.gatewayId] || {}).name);
  }
  if (n.firewall && moving) await applyFirewall(store, nodeId, ctx, log); // old gateway out of the allow-list
  if (prev.firewall && !n.firewall && (n.ssh || n.credRef)) await applyFirewall(store, nodeId, ctx, log, { forceRemove: true }); // lock switched off
  n.applied = { gatewayId: n.gatewayId, route };
  n.appliedAt = new Date().toISOString();
  await saveNodeProf(store, n);
  await autoAliases(store, log, [nodeId]);
  await addLog(store, moving ? 'move-node' : 'protect-node', pn.name, `${range} → ${address} via ${gw.name}${n.firewall ? ', firewall locked' : ''}`);
  log(`Done. Node “${pn.name}” is protected by ${gw.name}.`);
  return publicNodeProf(n);
}

async function unprotectNode(store, nodeId, log) {
  nodeId = Number(nodeId);
  const ctx = await loadCtx(store);
  const n = ctx.nodesP[nodeId];
  if (!n || !n.protected) throw new UserError('This node is not protected.');
  const gw = ctx.gws[n.gatewayId];
  log(`Removing protection from “${n.name}” …`);
  const off = { ...n, protected: false };
  ctx.nodesP[nodeId] = off;
  for (const sv of ctx.servers.filter((x) => x.node === nodeId)) {
    const prof = ctx.serversP[sv.id];
    if (!prof || !(prof.applied || []).length) continue;
    await syncServerRoutes(store, sv, off, prof, log, { gws: ctx.gws });
    await saveServerProf(store, prof);
  }
  if (n.firewall) await applyFirewall(store, nodeId, ctx, log);
  if (n.applied) await dropRoute(store, n.applied.gatewayId, n.applied.route, log, (gw || {}).name);
  off.applied = null;
  await saveNodeProf(store, off);
  await autoAliases(store, log, [nodeId]);
  await addLog(store, 'unprotect-node', n.name, 'Protection removed');
  log(`“${n.name}” is no longer protected. Players can only reach it directly again if its own firewall allows it.`);
  return publicNodeProf(off);
}

/** Take over a range route made by hand on the DreamGate page as this node's protection (no change on the gateway). */
async function adoptNode(store, nodeId, body, log) {
  nodeId = Number(nodeId);
  const ctx = await loadCtx(store);
  const pn = ctx.nodes.find((n) => n.id === nodeId);
  if (!pn) throw new UserError('That node no longer exists in Pterodactyl.');
  const gw = ctx.gws[body.gatewayId];
  if (!gw) throw new UserError('That gateway is not in the panel any more.');
  const live = await liveRoutes(store, ctx.gws, { fresh: true });
  const x = live.routes.find((y) => y.gatewayId === body.gatewayId && String(y.route.port) === String(body.port) && !y.route.host && !y.route.ip);
  if (!x) throw new UserError(`No route ${body.port} on ${gw.name} any more — refresh the page.`);
  const b = liveBackend(x.route);
  if (b.port !== null) throw new UserError('That route sends every port to one port; only same-port range routes can be adopted.');
  const prev = ctx.nodesP[nodeId] || { pteroId: nodeId };
  const route = { name: x.route.name, port: String(x.route.port), backend: b.host, proxyProtocol: Boolean(x.route.proxyProtocol) };
  if (x.route.mode === 'any') route.mode = 'any';
  if (x.route.udp) route.udp = true;
  if (x.route.udpProxyProtocol) route.udpProxyProtocol = true;
  const n = {
    ...prev,
    pteroId: nodeId,
    name: pn.name,
    address: b.host,
    range: String(x.route.port),
    gatewayId: body.gatewayId,
    javaRealIp: route.proxyProtocol,
    udp: Boolean(route.udp),
    bedrockRealIp: Boolean(route.udpProxyProtocol),
    anyTcp: route.mode === 'any',
    aliases: prev.aliases || false,
    firewall: prev.firewall || false,
    protected: true,
    applied: { gatewayId: body.gatewayId, route },
    appliedAt: new Date().toISOString(),
  };
  await saveNodeProf(store, n);
  await dropLiveCache(store);
  await autoAliases(store, log, [nodeId]);
  await addLog(store, 'adopt-node', pn.name, `Adopted existing route ${route.port} → ${b.host} on ${gw.name}`);
  log(`“${pn.name}” now uses the existing route ${route.port} → ${b.host} on ${gw.name} as its protection. Nothing changed on the gateway.`);
  return publicNodeProf(n);
}

/** Save the address DreamGate forwards to for a node, without protecting it. */
async function setNodeAddress(store, nodeId, body, log) {
  nodeId = Number(nodeId);
  const address = String(body.address || '').trim();
  if (!wg.RE.ipv4.test(address) && !wg.RE.host.test(address)) throw new UserError('Enter the node’s public IP', { address: 'The node’s public IP, e.g. 34.131.69.55' });
  const n = (await store.kvGet(NODES, String(nodeId))) || { pteroId: nodeId };
  n.address = address;
  await saveNodeProf(store, n);
  await dropLiveCache(store);
  log(`Node address saved: ${address}.`);
  return publicNodeProf(n);
}

// ---------------------------------------------------------------------------
// servers
// ---------------------------------------------------------------------------
const triState = (v) => (v === true || v === 'on' ? true : v === false || v === 'off' ? false : null);

/** Save a server's protection settings and apply them (routes, firewall, aliases). */
async function saveServer(store, serverId, body, log, { force = false } = {}) {
  serverId = Number(serverId);
  const ctx = await loadCtx(store);
  const sv = ctx.servers.find((x) => x.id === serverId);
  if (!sv) throw new UserError('That server no longer exists in Pterodactyl.');
  const node = ctx.nodesP[sv.node];
  const prev = ctx.serversP[serverId] || { pteroId: serverId };
  const mode = body.mode === 'own' ? 'own' : 'inherit';
  const p = {
    ...prev,
    pteroId: serverId,
    name: sv.name,
    mode,
    javaRealIp: triState(body.javaRealIp),
    bedrockRealIp: triState(body.bedrockRealIp),
    role: body.role === '' ? null : cfg.ROLES[body.role] ? body.role : prev.role || null,
  };
  const fields = {};
  if (mode === 'own') {
    p.gatewayId = body.gatewayId;
    p.address = String(body.address || '').trim() || null;
    p.udp = body.udp !== false;
    p.anyTcp = body.anyTcp !== false;
    if (!ctx.gws[p.gatewayId]) fields.gatewayId = 'Pick a gateway';
    const addr = p.address || (node && node.address);
    if (!addr) fields.address = 'The node’s public IP (set it here, or protect the node once)';
    else if (!wg.RE.ipv4.test(addr) && !wg.RE.host.test(addr)) fields.address = 'An IP like 34.131.69.55';
  }
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
  const before = effective(sv, node, prev);
  const after = effective(sv, node, p);
  if (!after) log(mode === 'inherit' ? `Node “${(ctx.nodes.find((n) => n.id === sv.node) || {}).name}” is not protected, so this server isn’t either. Protect the node, or choose “Protect this server on its own”.` : 'Not protected.');

  const want = await syncServerRoutes(store, sv, node, p, log, { force, gws: ctx.gws });
  ctx.serversP[serverId] = p;
  if (node && node.firewall && (node.ssh || node.credRef)) await applyFirewall(store, sv.node, ctx, log);

  await saveServerProf(store, p);
  await autoAliases(store, log, [sv.node]);
  const what = after ? `${after.via === 'own' ? `own protection via ${ctx.gws[after.gatewayId].name}` : 'protected by its node'}; Java real IP ${after.javaRealIp ? 'on' : 'off'}, Bedrock real IP ${after.bedrockRealIp ? 'on' : 'off'}` : 'not protected';
  await addLog(store, 'server', sv.name, `${what} (${want.routes.length} exact-port route(s))`);
  log(`Saved: ${what}.`);
  if (after && (before ? before.javaRealIp !== after.javaRealIp || before.bedrockRealIp !== after.bedrockRealIp : true)) {
    log('Real-IP settings changed: run “Check config” so the server expects the same thing DreamGate sends.');
  }
  return { effective: after, routes: want.routes.length };
}

/** Re-apply everything for one server (e.g. after it moved to another node in Pterodactyl). */
async function syncServer(store, serverId, log) {
  const prof = (await store.kvGet(SERVERS, String(serverId))) || {};
  return saveServer(store, serverId, { ...prof, javaRealIp: prof.javaRealIp, bedrockRealIp: prof.bedrockRealIp }, log, { force: true });
}

async function readServerFiles(c, sv) {
  const root = await c.listFiles(sv.identifier, '/');
  const names = (list) => list.map((f) => f.name);
  const dirs = new Set(root.filter((f) => !f.file).map((f) => f.name));
  const files = {
    root: names(root),
    config: dirs.has('config') ? names(await c.listFiles(sv.identifier, '/config')) : null,
    plugins: dirs.has('plugins') ? names(await c.listFiles(sv.identifier, '/plugins')) : null,
  };
  const { software, paths } = cfg.detect(files);
  const contents = {};
  for (const [k, path] of Object.entries(paths)) contents[k] = await c.readFile(sv.identifier, path).catch(() => null);
  if (software === 'velocity' && contents.velocity && !cfg.tomlString(contents.velocity, 'forwarding-secret')) {
    const name = (cfg.tomlString(contents.velocity, 'forwarding-secret-file') || 'forwarding.secret').replace(/^\/+/, '');
    contents.secretFile = await c.readFile(sv.identifier, `/${name}`).catch(() => null);
  }
  return { software, paths, contents };
}

/** Cheap look at a server's root folder: 'velocity' | 'paper' | 'other' | 'unknown' */
async function quickSoftware(c, sv) {
  const names = (await c.listFiles(sv.identifier, '/').catch(() => null)) || null;
  if (!names) return 'unknown';
  const has = (n) => names.some((f) => f.name === n);
  if (has('velocity.toml')) return 'velocity';
  if (has('config') || has('paper.yml')) return 'paper';
  if (has('server.properties') || has('spigot.yml')) return 'spigot';
  return 'other';
}

/**
 * What DreamGate sends to this server. The live routes on the gateways are the truth (they
 * include routes made by hand); the saved settings are only used if no gateway answered.
 */
async function wantFor(store, ctx, sv, prof) {
  const live = await liveRoutes(store, ctx.gws);
  const addr = guessAddresses(ctx.nodes, ctx.servers, live, ctx.gws, ctx.nodesP)[sv.node].address;
  const reachable = Object.keys(ctx.gws).some((id) => !live.errors[id]);
  if (reachable) {
    const lw = liveWant(sv, addr, live, ctx.gws);
    return { javaRealIp: lw.javaRealIp, bedrockRealIp: lw.bedrockRealIp, shieldIps: lw.shieldIps, conflict: lw.conflict, reached: lw.java.length > 0, source: 'live' };
  }
  const e = effective(sv, ctx.nodesP[sv.node], prof);
  return {
    javaRealIp: Boolean(e && e.javaRealIp),
    bedrockRealIp: Boolean(e && e.udp && e.bedrockRealIp),
    shieldIps: e && ctx.gws[e.gatewayId] ? [ctx.gws[e.gatewayId].ip] : [],
    reached: Boolean(e),
    source: 'saved',
  };
}

/**
 * A Paper server with Velocity forwarding on sits behind a Velocity. That Velocity is "on
 * DreamNodes" only if the same owner has one here; otherwise it's hosted elsewhere and has to
 * connect through the shield like any player.
 */
async function guessRoleFor(ctx, sv, software, contents) {
  const g = cfg.guessRole(software, contents);
  if (g !== 'backend-local') return g;
  for (const other of ctx.servers.filter((x) => x.user === sv.user && x.id !== sv.id)) {
    const p = ctx.serversP[other.id];
    if ((p && (p.role === 'velocity' || (p.lastCheck && p.lastCheck.software === 'velocity'))) || (await ctx.c.listFiles(other.identifier, '/').catch(() => [])).some((f) => f.name === 'velocity.toml')) return 'backend-local';
  }
  return 'backend-remote';
}

/** Read the server's config through the Client API and compare it with what DreamGate sends. */
async function checkServer(store, serverId, log = () => {}) {
  serverId = Number(serverId);
  const ctx = await loadCtx(store);
  const sv = ctx.servers.find((x) => x.id === serverId);
  if (!sv) throw new UserError('That server no longer exists in Pterodactyl.');
  const prof = ctx.serversP[serverId] || { pteroId: serverId, name: sv.name, mode: 'inherit' };
  const want = await wantFor(store, ctx, sv, prof);
  const { software, paths, contents } = await viaPtero(() => readServerFiles(ctx.c, sv));
  const guessed = await guessRoleFor(ctx, sv, software, contents);
  const role = prof.role || guessed;
  const report = cfg.analyse(software, paths, contents, role, want);
  report.guessedRole = guessed;
  report.protected = want.reached;
  report.want = want;
  report.fixable = Object.keys(cfg.plan(report, contents, want).files).length > 0;
  prof.lastCheck = { at: new Date().toISOString(), ok: report.ok, fixable: report.fixable, software, role, javaOk: !report.java || report.java.current === report.java.expected || report.java.current === null, problems: report.problems };
  await saveServerProf(store, prof);
  log(report.ok ? `“${sv.name}”: config matches what DreamGate sends.` : `“${sv.name}”: ${report.problems.join(' ')}`);
  return report;
}

/** Fix the server's config so it matches DreamGate, then restart it if it was running. */
async function fixServer(store, serverId, body, log) {
  serverId = Number(serverId);
  const ctx = await loadCtx(store);
  const sv = ctx.servers.find((x) => x.id === serverId);
  if (!sv) throw new UserError('That server no longer exists in Pterodactyl.');
  const prof = ctx.serversP[serverId] || { pteroId: serverId, name: sv.name, mode: 'inherit' };
  if (body.role && cfg.ROLES[body.role]) prof.role = body.role;
  const want = await wantFor(store, ctx, sv, prof);
  const { software, paths, contents } = await viaPtero(() => readServerFiles(ctx.c, sv));
  const role = prof.role || (await guessRoleFor(ctx, sv, software, contents));
  const report = cfg.analyse(software, paths, contents, role, want);
  const p = cfg.plan(report, contents, want);
  if (!Object.keys(p.files).length) {
    p.skipped.forEach((x) => log(`Skipped: ${x}`));
    log(report.ok ? 'Nothing to change: the config already matches.' : `Can’t fix this automatically: ${report.problems.join(' ')}`);
  } else {
    const before = Object.fromEntries(Object.entries(paths).map(([k, v]) => [v, contents[k]]));
    for (const [file, text] of Object.entries(p.files)) {
      // keep the file as it was right before this change
      if (before[file] != null) await viaPtero(() => ctx.c.writeFile(sv.identifier, `${file}.dn-backup`, before[file]));
      await viaPtero(() => ctx.c.writeFile(sv.identifier, file, text));
    }
    p.changed.forEach((x) => log(`Changed ${x} (backup saved as .dn-backup)`));
    p.skipped.forEach((x) => log(`Skipped: ${x}`));
    if (body.restart !== false) {
      const state = await viaPtero(() => ctx.c.state(sv.identifier)).catch(() => 'unknown');
      if (state === 'running' || state === 'starting') {
        await viaPtero(() => ctx.c.power(sv.identifier, 'restart'));
        log('Restarting the server so the change takes effect.');
      } else log(`Server is ${state}: the change applies on its next start.`);
    }
  }
  const fixedAll = Object.keys(p.files).length > 0 && !p.skipped.length;
  prof.lastCheck = { at: new Date().toISOString(), ok: report.ok || fixedAll, software, role, javaOk: fixedAll || !report.java || report.java.current === report.java.expected, problems: fixedAll ? [] : report.problems };
  await saveServerProf(store, prof);
  await addLog(store, 'fix-config', sv.name, p.changed.length ? p.changed.join('; ') : 'No changes needed', !p.skipped.length);
  return { changed: p.changed, skipped: p.skipped };
}

// ---------------------------------------------------------------------------
// server details: the chosen setup's guide as a live checklist
// ---------------------------------------------------------------------------
async function detailsCtx(store, serverId, body) {
  serverId = Number(serverId);
  const ctx = await loadCtx(store);
  const sv = ctx.servers.find((x) => x.id === serverId);
  if (!sv) throw new UserError('That server no longer exists in Pterodactyl.');
  const live = await liveRoutes(store, ctx.gws);
  const addr = guessAddresses(ctx.nodes, ctx.servers, live, ctx.gws, ctx.nodesP);
  const prof = ctx.serversP[serverId] || { pteroId: serverId, name: sv.name, mode: 'inherit' };
  const saved = prof.setup || {};
  const owner = (await ctx.c.users().catch(() => [])).find((u) => u.id === sv.user) || null;
  const mine = ctx.servers.filter((x) => x.user === sv.user && x.id !== sv.id);

  const files = {}; // id -> { software, paths, contents }
  const read = async (x) => (files[x.id] = files[x.id] || (await viaPtero(() => readServerFiles(ctx.c, x))));
  const selfFiles = await read(sv);
  const quick = {};
  await Promise.all(mine.map(async (x) => (quick[x.id] = await quickSoftware(ctx.c, x))));
  const ownerHas = { velocity: Object.values(quick).includes('velocity'), paper: Object.values(quick).includes('paper') };
  const selfFacts = guide.factsFromFiles(selfFiles.software, selfFiles.contents);
  const suggested = guide.suggestSetup(selfFacts, ownerHas);
  const setup = guide.SETUPS[body.setup] ? body.setup : saved.type || suggested;

  // the network around it (network-local): who is the proxy, who are the backends
  let proxy = null;
  let backs = [];
  if (setup === 'network-local') {
    if (selfFiles.software === 'velocity') {
      proxy = sv;
      const ids = Array.isArray(body.backendIds) ? body.backendIds.map(Number) : saved.backendIds || mine.filter((x) => quick[x.id] === 'paper').map((x) => x.id);
      backs = ids.map((id) => ctx.servers.find((x) => x.id === id)).filter(Boolean);
    } else {
      const pid = Number(body.proxyId) || saved.proxyId || (mine.find((x) => quick[x.id] === 'velocity') || {}).id;
      proxy = ctx.servers.find((x) => x.id === pid) || null;
      const pprof = proxy ? ctx.serversP[proxy.id] : null;
      const ids = new Set([...((pprof && pprof.setup && pprof.setup.backendIds) || []), sv.id]);
      backs = [...ids].map((id) => ctx.servers.find((x) => x.id === id)).filter(Boolean);
    }
  }
  const involved = [sv, proxy, ...backs].filter(Boolean).filter((x, i, a) => a.findIndex((y) => y.id === x.id) === i);
  for (const x of involved) await read(x);
  const joinIps = await resolveJoinHosts(involved);
  const gwIps = new Set(Object.values(ctx.gws).map((g) => g.ip));
  const nodeAddress = addr[sv.node].address;

  const info = (x) => {
    const lw = liveWant(x, addr[x.node].address, live, ctx.gws);
    const f = files[x.id];
    const shown = [...new Set(x.allocations.map((a) => a.alias || (isPublicIp(a.ip) ? a.ip : null)).filter(Boolean))];
    return {
      id: x.id,
      name: x.name,
      ports: x.allocations.map((a) => a.port),
      port: (x.allocations.find((a) => a.id === x.primaryAllocation) || x.allocations[0] || {}).port,
      join: shown.map((h) => ({ host: h, ips: joinIps[h] || null, gateway: Boolean(joinIps[h] && joinIps[h].some((ip) => gwIps.has(ip))) })),
      route: { reached: lw.java.length > 0, javaRealIp: lw.javaRealIp, bedrockRealIp: lw.bedrockRealIp, udp: lw.udp.length > 0, gateways: lw.gatewayIds.map((id) => (ctx.gws[id] || { name: id }).name), conflict: lw.conflict, shieldIps: lw.shieldIps },
      facts: guide.factsFromFiles(f.software, f.contents),
      geyserFile: f.paths.geyser || null,
    };
  };
  const self = info(sv);
  const secret = String(body.secret || '').trim() || (saved.secret ? box.decrypt(saved.secret) : '');
  const shieldIp = self.route.shieldIps[0] || (proxy && info(proxy).route.shieldIps[0]) || Object.values(ctx.gws)[0]?.ip || null;
  const settings = await getSettings(store);
  const viaGw = liveWant(sv, addr[sv.node].address, live, ctx.gws).gatewayIds[0] || (proxy && liveWant(proxy, addr[proxy.node].address, live, ctx.gws).gatewayIds[0]) || Object.keys(ctx.gws)[0];
  const shownName = viaGw ? shownFor(settings, ctx.gws, viaGw) : shieldIp;
  const steps = guide.buildSteps({
    setup,
    self,
    proxy: proxy ? info(proxy) : null,
    backends: backs.map(info),
    secret: setup === 'network-remote' ? secret : null,
    shieldIp,
    shownName,
    nodeAddress,
  });
  return { ctx, sv, prof, owner, setup, suggested, saved, proxy, backs, files, self, steps, secret, mine, quick };
}

function detailsOut(d) {
  const brief = (x) => ({ id: x.id, name: x.name, ports: x.allocations.map((a) => a.port) });
  const all = d.ctx.servers.filter((x) => x.id !== d.sv.id);
  return {
    server: { ...d.self, node: (d.ctx.nodes.find((n) => n.id === d.sv.node) || {}).name, software: d.files[d.sv.id].software },
    owner: d.owner ? { id: d.owner.id, username: d.owner.username, email: d.owner.email } : null,
    setup: d.setup,
    suggested: d.suggested,
    savedSetup: d.saved.type || null,
    setups: guide.SETUPS,
    hasSecret: Boolean(d.secret),
    proxy: d.proxy ? brief(d.proxy) : null,
    backends: d.backs.map(brief),
    candidates: {
      // the owner's servers first, then everyone else's
      proxies: [...d.mine.filter((x) => d.quick[x.id] === 'velocity'), ...(d.files[d.sv.id].software === 'velocity' ? [] : all.filter((x) => x.user !== d.sv.user))].map(brief),
      backends: [...d.mine, ...all.filter((x) => x.user !== d.sv.user)].map((x) => ({ ...brief(x), owner: x.user === d.sv.user, software: d.quick[x.id] || null })),
    },
    steps: d.steps,
    counts: {
      ok: d.steps.filter((x) => x.status === 'ok').length,
      todo: d.steps.filter((x) => x.status === 'todo').length,
      fixable: d.steps.filter((x) => x.status === 'todo' && x.edit && !x.careful).length,
      manual: d.steps.filter((x) => x.status === 'manual' || (x.status === 'todo' && !x.edit)).length,
    },
  };
}

async function rememberCheck(store, d) {
  const javaBad = d.steps.some((x) => x.server === d.sv.id && /:(pp|haproxy)$/.test(x.id) && x.status === 'todo');
  const todo = d.steps.filter((x) => x.status === 'todo' && !x.group);
  d.prof.lastCheck = {
    at: new Date().toISOString(),
    ok: !todo.length,
    fixable: todo.some((x) => x.edit),
    software: d.files[d.sv.id].software,
    role: d.prof.role || null,
    setup: d.setup,
    javaOk: !javaBad,
    problems: todo.map((x) => `${x.title}${x.now ? ` (now ${x.now})` : ''}`),
  };
  await saveServerProf(store, d.prof);
}

async function serverDetails(store, serverId, body, log = () => {}) {
  const d = await detailsCtx(store, serverId, body || {});
  await rememberCheck(store, d);
  const out = detailsOut(d);
  log(`${d.sv.name} · ${guide.SETUPS[d.setup].title}: ${out.counts.ok} ok, ${out.counts.todo} to do (${out.counts.fixable} the panel can fix).`);
  return out;
}

const ROLE_OF = { direct: 'direct', 'network-remote': 'backend-remote', 'proxy-only': 'velocity' };

/** Save the chosen setup and apply the fixable steps (all, or the ones given). */
async function applySetup(store, serverId, body, log) {
  const d = await detailsCtx(store, serverId, body || {});
  const only = Array.isArray(body.stepIds) ? new Set(body.stepIds) : null;
  // "fix all" never includes careful steps; those run only when picked on their own
  const todo = body.saveOnly ? [] : d.steps.filter((x) => x.status === 'todo' && x.edit && (only ? only.has(x.id) : !x.careful));

  // group edits per server and file, apply in order on the current text
  const byServer = {};
  for (const st of todo) {
    const e = st.edit;
    const f = d.files[e.server];
    const key = Object.entries(f.paths).find(([, v]) => v === e.file);
    const cur = byServer[e.server] && byServer[e.server][e.file] !== undefined ? byServer[e.server][e.file] : key ? f.contents[key[0]] : null;
    if (cur == null) {
      log(`Skipped “${st.title}”: ${e.file} couldn’t be read.`);
      continue;
    }
    const next = guide.applyEdit(cur, e);
    if (next == null) {
      log(`Skipped “${st.title}”: the setting couldn’t be changed safely.`);
      continue;
    }
    (byServer[e.server] = byServer[e.server] || {})[e.file] = next;
    log(`${(d.ctx.servers.find((x) => x.id === e.server) || {}).name}: ${st.title}`);
  }
  const changed = [];
  for (const [sid, filesMap] of Object.entries(byServer)) {
    const x = d.ctx.servers.find((y) => y.id === Number(sid));
    const f = d.files[x.id];
    for (const [file, text] of Object.entries(filesMap)) {
      const key = Object.entries(f.paths).find(([, v]) => v === file);
      if (key && f.contents[key[0]] != null) await viaPtero(() => d.ctx.c.writeFile(x.identifier, `${file}.dn-backup`, f.contents[key[0]]));
      await viaPtero(() => d.ctx.c.writeFile(x.identifier, file, text));
    }
    changed.push(x);
  }

  // remember the choice (and the network around it)
  const setupRec = { type: d.setup, at: new Date().toISOString() };
  if (d.setup === 'network-local') {
    if (d.proxy && d.proxy.id === d.sv.id) setupRec.backendIds = d.backs.map((x) => x.id);
    else if (d.proxy) setupRec.proxyId = d.proxy.id;
  }
  if (d.setup === 'network-remote' && body.secret) setupRec.secret = box.encrypt(String(body.secret).trim());
  else if (d.saved.secret && d.setup === 'network-remote') setupRec.secret = d.saved.secret;
  d.prof.setup = setupRec;
  d.prof.role = d.setup === 'network-local' ? (d.proxy && d.proxy.id === d.sv.id ? 'velocity' : 'backend-local') : ROLE_OF[d.setup] || d.prof.role || null;
  await saveServerProf(store, d.prof);
  if (d.setup === 'network-local' && d.proxy) {
    const pp = d.proxy.id === d.sv.id ? d.prof : d.ctx.serversP[d.proxy.id] || { pteroId: d.proxy.id, name: d.proxy.name, mode: 'inherit' };
    if (d.proxy.id !== d.sv.id) {
      pp.setup = { type: 'network-local', backendIds: [...new Set([...((pp.setup && pp.setup.backendIds) || []), ...d.backs.map((x) => x.id)])], at: setupRec.at };
      pp.role = 'velocity';
      await saveServerProf(store, pp);
    }
    for (const b of d.backs) {
      if (b.id === d.sv.id) continue;
      const bp = d.ctx.serversP[b.id] || { pteroId: b.id, name: b.name, mode: 'inherit' };
      bp.setup = { type: 'network-local', proxyId: d.proxy.id, at: setupRec.at };
      bp.role = 'backend-local';
      await saveServerProf(store, bp);
    }
  }

  if (changed.length && body.restart !== false) {
    const order = [...changed.filter((x) => !d.proxy || x.id !== d.proxy.id), ...changed.filter((x) => d.proxy && x.id === d.proxy.id)];
    for (const x of order) {
      const st = await viaPtero(() => d.ctx.c.state(x.identifier)).catch(() => 'unknown');
      if (st === 'running' || st === 'starting') {
        await viaPtero(() => d.ctx.c.power(x.identifier, 'restart'));
        log(`Restarting ${x.name}.`);
      }
    }
  }
  await addLog(store, 'setup', d.sv.name, `${guide.SETUPS[d.setup].title}: ${todo.length ? `${todo.length} step(s) applied on ${changed.map((x) => x.name).join(', ')}` : 'setup saved'}`);
  log(todo.length ? `Applied ${todo.length} step(s). Backups saved as .dn-backup.` : `Saved: ${guide.SETUPS[d.setup].title}.`);
  // fresh view after the change
  return serverDetails(store, serverId, { ...body, secret: body.secret });
}

// ---------------------------------------------------------------------------
// owner networks: one Velocity + its Paper backends, set up in one click
// ---------------------------------------------------------------------------
async function inspectNetwork(store, userId, log) {
  userId = Number(userId);
  const ctx = await loadCtx(store);
  const list = ctx.servers.filter((x) => x.user === userId && !x.suspended);
  if (!list.length) throw new UserError('This owner has no active servers.');
  const out = [];
  for (const sv of list) {
    try {
      const { software } = await viaPtero(() => readServerFiles(ctx.c, sv));
      out.push({ id: sv.id, name: sv.name, software, ports: sv.allocations.map((a) => a.port) });
      log(`${sv.name}: ${software}`);
    } catch (e) {
      out.push({ id: sv.id, name: sv.name, software: 'unreadable', error: e.message, ports: sv.allocations.map((a) => a.port) });
      log(`${sv.name}: couldn’t read files (${e.message})`);
    }
  }
  const proxies = out.filter((x) => x.software === 'velocity');
  const backends = out.filter((x) => /^paper/.test(x.software));
  if (!proxies.length) log('No Velocity server found for this owner.');
  return { servers: out, proxyId: proxies.length === 1 ? proxies[0].id : null, backendIds: backends.map((x) => x.id) };
}

async function networkSetup(store, userId, body, log) {
  userId = Number(userId);
  const apply = Boolean(body.apply);
  const ctx = await loadCtx(store);
  const mine = ctx.servers.filter((x) => x.user === userId);
  const proxy = mine.find((x) => x.id === Number(body.proxyId));
  if (!proxy) throw new UserError('Pick this owner’s Velocity server.');
  const backs = (Array.isArray(body.backendIds) ? body.backendIds : []).map(Number).filter((id) => id !== proxy.id).map((id) => mine.find((x) => x.id === id)).filter(Boolean);
  if (!backs.length) throw new UserError('Tick at least one Paper backend.');

  // read everything first
  const pf = await viaPtero(() => readServerFiles(ctx.c, proxy));
  if (pf.software !== 'velocity') throw new UserError(`${proxy.name} is not a Velocity server (found ${pf.software}).`);
  const secretName = (cfg.tomlString(pf.contents.velocity, 'forwarding-secret-file') || 'forwarding.secret').replace(/^\/+/, '');
  pf.contents.secretFile = cfg.tomlString(pf.contents.velocity, 'forwarding-secret') ? null : await ctx.c.readFile(proxy.identifier, `/${secretName}`).catch(() => null);
  const bfiles = [];
  for (const sv of backs) bfiles.push({ sv, f: await viaPtero(() => readServerFiles(ctx.c, sv)) });

  const plan = cfg.planNetwork(
    { name: proxy.name, contents: pf.contents },
    bfiles.map(({ sv, f }) => ({ name: sv.name, software: f.software, ports: sv.allocations.map((a) => a.port), contents: f.contents }))
  );

  // the proxy's own real-IP settings must match what DreamGate sends to it
  const pprof = ctx.serversP[proxy.id] || { pteroId: proxy.id, name: proxy.name, mode: 'inherit' };
  const want = await wantFor(store, ctx, proxy, pprof);
  const pcontents = { ...pf.contents, velocity: plan.proxy.files['/velocity.toml'] || pf.contents.velocity };
  const rep = cfg.analyse('velocity', pf.paths, pcontents, 'velocity', want);
  const rip = cfg.plan(rep, pcontents, want);
  Object.assign(plan.proxy.files, rip.files);
  plan.proxy.changes.push(...rip.changed);
  if (want.conflict) plan.problems.push(want.conflict);
  if (!want.reached) plan.problems.push(`${proxy.name} isn’t reached through any gateway yet. Protect its node (or the server) so players get DDoS protection.`);

  const result = {
    secret: plan.secret,
    problems: plan.problems,
    proxy: { id: proxy.id, name: proxy.name, changes: plan.proxy.changes, realIp: want.javaRealIp },
    backends: plan.backends.map((b, i) => ({ id: backs[i].id, name: b.name, changes: b.changes, skipped: b.skipped, missingInProxy: b.missingInProxy })),
    applied: false,
  };
  const describe = () => {
    log(`${proxy.name} (Velocity): ${plan.proxy.changes.length ? plan.proxy.changes.join('; ') : 'already set up'}`);
    result.backends.forEach((b) => log(`${b.name}: ${b.changes.length ? b.changes.join('; ') : 'already set up'}${b.skipped.length ? ` (skipped: ${b.skipped.join('; ')})` : ''}${b.missingInProxy ? ' — not listed in velocity.toml [servers]' : ''}`));
    plan.problems.forEach((x) => log(`WARNING: ${x}`));
  };
  if (!apply) {
    describe();
    return result;
  }
  if (!pf.contents.secretFile && !cfg.tomlString(pf.contents.velocity, 'forwarding-secret')) throw new UserError(plan.problems[0] || 'No forwarding secret found on the Velocity server.');

  const write = async (sv, files, contents, paths) => {
    const before = Object.fromEntries(Object.entries(paths).map(([k, v]) => [v, contents[k]]));
    for (const [file, text] of Object.entries(files)) {
      if (before[file] != null) await viaPtero(() => ctx.c.writeFile(sv.identifier, `${file}.dn-backup`, before[file]));
      await viaPtero(() => ctx.c.writeFile(sv.identifier, file, text));
    }
    return Object.keys(files).length;
  };
  const restartList = [];
  if (await write(proxy, plan.proxy.files, pf.contents, pf.paths)) restartList.push(proxy);
  for (const [i, b] of plan.backends.entries()) {
    const { sv, f } = bfiles[i];
    if (await write(sv, b.files, f.contents, f.paths)) restartList.push(sv);
  }
  describe();
  // remember what each server is, so later checks expect the right thing
  await saveServerProf(store, { ...pprof, role: 'velocity' });
  for (const { sv } of bfiles) await saveServerProf(store, { ...(ctx.serversP[sv.id] || { pteroId: sv.id, name: sv.name, mode: 'inherit' }), role: 'backend-local' });

  if (body.restart !== false) {
    // backends first, so they're ready when the proxy comes back
    for (const sv of [...restartList.filter((x) => x.id !== proxy.id), ...restartList.filter((x) => x.id === proxy.id)]) {
      const st = await viaPtero(() => ctx.c.state(sv.identifier)).catch(() => 'unknown');
      if (st === 'running' || st === 'starting') {
        await viaPtero(() => ctx.c.power(sv.identifier, 'restart'));
        log(`Restarting ${sv.name}.`);
      }
    }
  }
  result.applied = true;
  const owner = (await ctx.c.users().catch(() => [])).find((u) => u.id === userId);
  await addLog(store, 'network', owner ? owner.username : `user #${userId}`, `Velocity network: ${proxy.name} + ${backs.map((b) => b.name).join(', ')} (${restartList.length} server(s) changed)`);
  log(restartList.length ? `Done: ${restartList.length} server(s) changed. Backups saved as .dn-backup.` : 'Done: everything was already set up.');
  return result;
}

// ---------------------------------------------------------------------------
// health: are the routes we applied still on the gateways, unchanged?
// ---------------------------------------------------------------------------
async function verify(store, log) {
  const [gws, nodesP, serversP] = await Promise.all([gatewayMap(store), nodeProfiles(store), serverProfiles(store)]);
  const expected = [];
  for (const n of Object.values(nodesP)) if (n.protected && n.applied) expected.push({ who: `node “${n.name}”`, ...n.applied });
  for (const s of Object.values(serversP)) for (const a of s.applied || []) expected.push({ who: `server “${s.name}”`, ...a });
  const byGw = {};
  for (const x of expected) (byGw[x.gatewayId] = byGw[x.gatewayId] || []).push(x);
  const problems = [];
  for (const [gid, list] of Object.entries(byGw)) {
    const gw = gws[gid];
    if (!gw) {
      list.forEach((x) => problems.push(`${x.who}: its gateway was removed from the panel.`));
      continue;
    }
    let routes;
    try {
      routes = await dg.listRoutes(store, gid);
    } catch (e) {
      problems.push(`${gw.name}: couldn’t read its routes (${e.message}).`);
      continue;
    }
    for (const x of list) {
      const live = routes.find((r) => routeKey(r) === routeKey(x.route));
      if (!live) problems.push(`${x.who}: route ${x.route.port} is missing on ${gw.name}.`);
      else if (String(live.backend) !== String(x.route.backend) || Boolean(live.proxyProtocol) !== Boolean(x.route.proxyProtocol) || Boolean(live.udp) !== Boolean(x.route.udp)) {
        problems.push(`${x.who}: route ${x.route.port} on ${gw.name} was changed by hand (now → ${live.backend}, real IP ${live.proxyProtocol ? 'on' : 'off'}).`);
      }
    }
    log(`${gw.name}: checked ${list.length} route(s).`);
  }
  problems.forEach((p) => log(`PROBLEM: ${p}`));
  if (!problems.length) log(expected.length ? 'Everything matches: every protected node and server has its route.' : 'Nothing is protected yet.');
  return { checked: expected.length, problems };
}

module.exports = {
  overview,
  saveConnection,
  savePanelSsh,
  removePanelSsh,
  setPanelLogin,
  setNodeLogin,
  credentialsInfo,
  setNodeSsh,
  protectNode,
  unprotectNode,
  adoptNode,
  setNodeAddress,
  inspectNetwork,
  networkSetup,
  serverDetails,
  applySetup,
  syncAliases,
  saveAliasSettings,
  hooks,
  aliasPlan,
  saveServer,
  syncServer,
  checkServer,
  fixServer,
  verify,
  // used by the automation (lib/auto.js)
  internal: {
    META,
    SERVERS,
    getSettings,
    hasPanelLogin,
    publicSettings,
    loadCtx,
    liveRoutes,
    dropLiveCache,
    guessAddresses,
    detectedRange,
    liveBackend,
    liveWant,
    inRange,
    effective,
    syncServerRoutes,
    saveServerProf,
    applyFirewall,
    aliasPlan,
    addLog,
    ALIAS_RE,
  },
  // pure, for tests
  nodeRoute,
  effective,
  serverRoutes,
  firewallNeeds,
  firewallScript,
  sameRoute,
  validateNode,
  liveFor,
  liveWant,
  guessAddresses,
};
