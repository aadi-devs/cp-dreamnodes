'use strict';
// WireGuard tunnels: one DDoS-protected hub VPS, many backend nodes.
//
// Hub  — runs interface `dntun` (10.66.0.1/24 by default). Public traffic for an IP or a
//        port range is DNAT'ed into the tunnel to a node. No SNAT: players keep their real IP.
// Node — joins the hub with a tunnel IP. Traffic that arrives through the tunnel is answered
//        through the tunnel (policy routing + connmark), everything else is unchanged.
//
// The control panel installs its own SSH key on every server it sets up (stored encrypted),
// so later changes don't need the root password again. WireGuard private keys never leave
// the servers they belong to.

const crypto = require('crypto');
const { utils: sshUtils } = require('ssh2');
const ssh = require('./ssh');
const box = require('./secretbox');
const SCRIPTS = require('./scripts.generated');

const HUBS = 'wg_hubs';
const NODES = 'wg_nodes';
const IFACE = 'dntun';

const RE = {
  ipv4: /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/,
  host: /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/,
  name: /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/,
};

class UserError extends Error {
  constructor(message, fields) {
    super(message);
    this.status = 400;
    this.fields = fields;
  }
}

const newId = (prefix) => `${prefix}-${crypto.randomBytes(4).toString('hex')}`;

// ---------------------------------------------------------------------------
// SSH helpers
// ---------------------------------------------------------------------------
function makeKeyPair(comment) {
  const k = sshUtils.generateKeyPairSync('ed25519', { comment });
  return { privateKey: k.private, publicKey: k.public.trim() };
}

function parseOutput(out) {
  const results = {};
  const lines = [];
  let error = null;
  for (const raw of out.split('\n')) {
    const line = raw.replace(/\s+$/, '');
    let m;
    if ((m = line.match(/^::result::([a-z_]+)=(.*)$/))) results[m[1]] = m[2];
    else if ((m = line.match(/^::error::(.*)$/))) {
      if (!error) error = m[1];
      lines.push(`ERROR: ${m[1]}`);
    } else if (line) lines.push(line);
  }
  return { results, lines, error };
}

/** Log in with the root password, check root, and install the panel's SSH key. */
async function bootstrap(creds, keyComment, log) {
  const conn = await ssh.connect(creds);
  const who = await ssh.exec(conn, 'id -u');
  if (who.out.trim() !== '0') {
    conn.end();
    throw new UserError('Tunnels need a root login. Use the root user (or enable root SSH).');
  }
  const keys = makeKeyPair(keyComment);
  const add = [
    'umask 077',
    'mkdir -p ~/.ssh',
    'touch ~/.ssh/authorized_keys',
    `grep -qxF ${ssh.shq(keys.publicKey)} ~/.ssh/authorized_keys || echo ${ssh.shq(keys.publicKey)} >> ~/.ssh/authorized_keys`,
  ].join(' && ');
  const r = await ssh.exec(conn, `bash -c ${ssh.shq(add)}`);
  if (r.code !== 0) {
    conn.end();
    throw new Error(`Could not install the control panel SSH key: ${r.out.trim()}`);
  }
  log(`Installed the control panel SSH key (${keyComment}) for future changes.`);
  return { conn, keys };
}

/** Connect to a managed server with its stored key. */
function connectManaged(server) {
  return ssh.connect({
    host: server.host,
    port: server.sshPort,
    username: 'root',
    privateKey: box.decrypt(server.sshKey),
  });
}

/** Upload a script + env file to a temp dir and run it in the foreground. */
async function runScript(conn, scriptName, scriptBody, envVars, log) {
  const dir = `/root/.dreamnodes-wg-${crypto.randomBytes(4).toString('hex')}`;
  await ssh.exec(conn, `mkdir -p -m 700 ${dir}`);
  await ssh.writeFile(conn, `${dir}/${scriptName}`, scriptBody, 0o700);
  const env = Object.entries(envVars)
    .map(([k, v]) => `${k}=${ssh.shq(v)}`)
    .join('\n');
  await ssh.writeFile(conn, `${dir}/run.env`, `${env}\n`, 0o600);
  const r = await ssh.exec(conn, `bash ${dir}/${scriptName} ${dir}/run.env 2>&1; c=$?; rm -rf ${dir}; exit $c`);
  const parsed = parseOutput(r.out);
  parsed.lines.forEach((l) => log(l));
  if (r.code !== 0 || parsed.error) throw new Error(parsed.error || `${scriptName} failed (exit ${r.code})`);
  return parsed.results;
}

// ---------------------------------------------------------------------------
// Config generation
// ---------------------------------------------------------------------------
function hubConfig(hub, nodes) {
  const out = [
    '# Managed by DreamNodes Control — changes made here are overwritten.',
    '[Interface]',
    `Address = ${hub.gateway}/24`,
    `ListenPort = ${hub.listenPort}`,
    'PrivateKey = __PRIVATE_KEY__',
    'PostUp = /etc/dreamnodes/tunnel-rules.sh up',
    'PostDown = /etc/dreamnodes/tunnel-rules.sh down',
  ];
  for (const n of nodes) {
    if (!n.publicKey) continue;
    out.push('', `# ${n.name} (${n.host})`, '[Peer]', `PublicKey = ${n.publicKey}`, `AllowedIPs = ${n.tunnelIp}/32`);
  }
  return `${out.join('\n')}\n`;
}

function hubRules(hub, nodes) {
  const lines = [
    '#!/bin/sh',
    '# Forwarding rules for the DreamNodes tunnel hub. Managed by DreamNodes Control.',
    'ipt() { iptables -w "$@"; }',
    'ipt -t nat -D PREROUTING -j DN-PRE 2>/dev/null || true',
    'ipt -D FORWARD -j DN-FWD 2>/dev/null || true',
    'ipt -t mangle -D FORWARD -j DN-MSS 2>/dev/null || true',
    'for c in "nat DN-PRE" "filter DN-FWD" "mangle DN-MSS"; do set -- $c; ipt -t "$1" -F "$2" 2>/dev/null || true; ipt -t "$1" -X "$2" 2>/dev/null || true; done',
    '[ "${1:-up}" = "down" ] && exit 0',
    'set -e',
    'sysctl -q -w net.ipv4.ip_forward=1',
    'ipt -t nat -N DN-PRE',
    'ipt -N DN-FWD',
    'ipt -t mangle -N DN-MSS',
    'ipt -t nat -I PREROUTING 1 -j DN-PRE',
    'ipt -I FORWARD 1 -j DN-FWD',
    'ipt -t mangle -I FORWARD 1 -j DN-MSS',
    `ipt -t mangle -A DN-MSS -o ${IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`,
    `ipt -t mangle -A DN-MSS -i ${IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu`,
    `ipt -A DN-FWD -o ${IFACE} -m conntrack --ctstate DNAT -j ACCEPT`,
    `ipt -A DN-FWD -i ${IFACE} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`,
    '# Never forward the hub\'s own SSH and WireGuard ports, or traffic coming out of the tunnel',
    `ipt -t nat -A DN-PRE -i ${IFACE} -j RETURN`,
    `ipt -t nat -A DN-PRE -p tcp --dport ${hub.sshPort} -j RETURN`,
    `ipt -t nat -A DN-PRE -p udp --dport ${hub.listenPort} -j RETURN`,
  ];
  for (const n of nodes) {
    for (const f of n.forwards || []) {
      lines.push(`# ${n.name}: ${describeForward(f)}`);
      if (f.proto === 'all') {
        lines.push(`ipt -t nat -A DN-PRE -d ${f.ip} -j DNAT --to-destination ${n.tunnelIp}`);
      } else {
        const ports = f.from === f.to ? `${f.from}` : `${f.from}:${f.to}`;
        for (const p of f.proto === 'both' ? ['tcp', 'udp'] : [f.proto]) {
          lines.push(`ipt -t nat -A DN-PRE -d ${f.ip} -p ${p} --dport ${ports} -j DNAT --to-destination ${n.tunnelIp}`);
        }
      }
    }
  }
  return `${lines.join('\n')}\n`;
}

function describeForward(f) {
  if (f.proto === 'all') return `${f.ip} (dedicated IP, all ports)`;
  const ports = f.from === f.to ? `${f.from}` : `${f.from}-${f.to}`;
  return `${f.ip}:${ports} ${f.proto === 'both' ? 'TCP+UDP' : f.proto.toUpperCase()}`;
}

async function applyHub(store, hub, log) {
  const nodes = (await store.kvList(NODES)).filter((n) => n.hubId === hub.id && n.publicKey);
  const conn = await connectManaged(hub);
  try {
    const dir = `/root/.dreamnodes-apply-${crypto.randomBytes(4).toString('hex')}`;
    await ssh.exec(conn, `mkdir -p -m 700 ${dir}`);
    await ssh.writeFile(conn, `${dir}/dntun.conf`, hubConfig(hub, nodes), 0o600);
    await ssh.writeFile(conn, `${dir}/tunnel-rules.sh`, hubRules(hub, nodes), 0o700);
    await ssh.writeFile(conn, `${dir}/wg-apply.sh`, SCRIPTS.wgApply, 0o700);
    const r = await ssh.exec(conn, `bash ${dir}/wg-apply.sh ${dir} 2>&1; c=$?; rm -rf ${dir}; exit $c`);
    const parsed = parseOutput(r.out);
    parsed.lines.forEach((l) => log(l));
    if (r.code !== 0 || parsed.error) throw new Error(parsed.error || `Applying the hub config failed (exit ${r.code})`);
    log(`Hub has ${nodes.length} node${nodes.length === 1 ? '' : 's'} and ${nodes.reduce((a, n) => a + (n.forwards || []).length, 0)} forward(s).`);
  } finally {
    conn.end();
  }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------
function parseCreds(body) {
  const fields = {};
  const host = String(body.host || '').trim();
  const sshPort = Number(body.sshPort) || 22;
  const password = typeof body.password === 'string' ? body.password : '';
  if (!RE.ipv4.test(host) && !RE.host.test(host)) fields.host = 'Enter a valid IP address or hostname';
  if (sshPort < 1 || sshPort > 65535) fields.sshPort = '1–65535';
  if (!password) fields.password = 'Root password is required';
  return { fields, creds: { host, port: sshPort, username: 'root', password } };
}

function normalizeForwards(input, hub, otherNodes) {
  const list = Array.isArray(input) ? input : [];
  if (list.length > 50) throw new UserError('Too many forwards (max 50 per node).');
  const out = [];
  const taken = [];
  for (const n of otherNodes) for (const f of n.forwards || []) taken.push({ ...f, node: n.name });

  const overlaps = (a, b) => {
    if (a.ip !== b.ip) return false;
    if (a.proto === 'all' || b.proto === 'all') return true;
    const protoClash = a.proto === 'both' || b.proto === 'both' || a.proto === b.proto;
    return protoClash && a.from <= b.to && b.from <= a.to;
  };

  for (const raw of list) {
    const f = {
      ip: String(raw.ip || '').trim(),
      proto: ['tcp', 'udp', 'both', 'all'].includes(raw.proto) ? raw.proto : 'both',
      from: Number(raw.from),
      to: Number(raw.to || raw.from),
    };
    if (!hub.publicIps.includes(f.ip)) throw new UserError(`${f.ip || 'That IP'} is not one of the hub's IPs (${hub.publicIps.join(', ')}).`);
    if (f.proto === 'all') {
      if (f.ip === hub.primaryIp) {
        throw new UserError(`${f.ip} is the hub's main IP — forward port ranges from it instead of the whole IP, or use one of its extra IPs.`);
      }
      delete f.from;
      delete f.to;
    } else {
      if (!Number.isInteger(f.from) || !Number.isInteger(f.to) || f.from < 1 || f.to > 65535 || f.from > f.to) {
        throw new UserError(`Invalid port range ${raw.from}–${raw.to}.`);
      }
    }
    for (const t of [...taken, ...out]) {
      if (overlaps(f, t)) {
        throw new UserError(`${describeForward(f)} overlaps with ${describeForward(t)}${t.node ? ` on ${t.node}` : ''}.`);
      }
    }
    out.push(f);
  }
  return out;
}

function nextTunnelIp(hub, nodes) {
  const prefix = hub.gateway.split('.').slice(0, 3).join('.');
  const used = new Set(nodes.map((n) => n.tunnelIp));
  for (let i = 2; i < 255; i++) {
    const ip = `${prefix}.${i}`;
    if (!used.has(ip)) return ip;
  }
  throw new UserError('This hub has no free tunnel IPs left.');
}

function publicHub(h, nodes = []) {
  return {
    id: h.id,
    name: h.name,
    host: h.host,
    sshPort: h.sshPort,
    endpoint: `${h.publicIp}:${h.listenPort}`,
    listenPort: h.listenPort,
    subnet: `${h.gateway.split('.').slice(0, 3).join('.')}.0/24`,
    gateway: h.gateway,
    publicIps: h.publicIps,
    primaryIp: h.primaryIp,
    publicIp: h.publicIp,
    iface: h.iface,
    createdAt: h.createdAt,
    nodes: nodes.map(publicNode),
  };
}

function publicNode(n) {
  return {
    id: n.id,
    hubId: n.hubId,
    name: n.name,
    host: n.host,
    sshPort: n.sshPort,
    tunnelIp: n.tunnelIp,
    forwards: n.forwards || [],
    forwardsText: (n.forwards || []).map(describeForward),
    createdAt: n.createdAt,
  };
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------
async function setupHub(store, body, log) {
  const { fields, creds } = parseCreds(body);
  const name = String(body.name || '').trim() || 'Protected hub';
  const listenPort = Number(body.listenPort) || 51820;
  const third = Number(body.subnetOctet ?? 66);
  if (!RE.name.test(name)) fields.name = 'Letters, numbers, space . _ - (max 40)';
  if (listenPort < 1024 || listenPort > 65535) fields.listenPort = '1024–65535';
  if (!Number.isInteger(third) || third < 0 || third > 255) fields.subnetOctet = '0–255';
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);

  const existing = (await store.kvList(HUBS)).find((h) => h.host === creds.host);
  if (existing) throw new UserError(`${creds.host} is already set up as hub “${existing.name}”.`);

  const id = newId('hub');
  log(`Connecting to root@${creds.host}:${creds.port} …`);
  const { conn, keys } = await bootstrap(creds, `dreamnodes-control-${id}`, log);
  let results;
  try {
    results = await runScript(conn, 'wg-hub-setup.sh', SCRIPTS.wgHubSetup, { LISTEN_PORT: listenPort, SSH_PORT: creds.port }, log);
  } finally {
    conn.end();
  }

  const hub = {
    id,
    name,
    host: creds.host,
    sshPort: creds.port,
    sshKey: box.encrypt(keys.privateKey),
    sshPublicKey: keys.publicKey,
    publicKey: results.public_key,
    listenPort,
    gateway: `10.${third}.0.1`,
    publicIps: (results.ips || '').split(',').filter(Boolean),
    primaryIp: results.primary_ip,
    publicIp: results.public_ip || results.primary_ip,
    iface: results.iface,
    createdAt: new Date().toISOString(),
  };
  if (!hub.publicKey) throw new Error('The hub did not report its WireGuard key.');
  await store.kvPut(HUBS, id, hub);
  log('Starting the hub tunnel …');
  await applyHub(store, hub, log);
  log(`Hub “${name}” is ready. Endpoint ${hub.publicIp}:${listenPort}, tunnel network ${hub.gateway.replace(/\.1$/, '.0')}/24.`);
  return publicHub(hub);
}

async function addNode(store, body, log) {
  const { fields, creds } = parseCreds(body);
  const name = String(body.name || '').trim() || creds.host;
  if (!RE.name.test(name)) fields.name = 'Letters, numbers, space . _ - (max 40)';
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);

  const hub = await store.kvGet(HUBS, String(body.hubId || ''));
  if (!hub) throw new UserError('Pick a hub first.');
  if (creds.host === hub.host) throw new UserError('The node must be a different server from the hub.');
  const all = (await store.kvList(NODES)).filter((n) => n.hubId === hub.id);
  if (all.find((n) => n.host === creds.host)) throw new UserError(`${creds.host} is already a node on this hub.`);
  const forwards = normalizeForwards(body.forwards, hub, all);
  const tunnelIp = nextTunnelIp(hub, all);

  const id = newId('node');
  log(`Connecting to root@${creds.host}:${creds.port} …`);
  const { conn, keys } = await bootstrap(creds, `dreamnodes-control-${id}`, log);
  let results;
  try {
    log(`Joining hub “${hub.name}” as ${tunnelIp}`);
    results = await runScript(
      conn,
      'wg-node-setup.sh',
      SCRIPTS.wgNodeSetup,
      { TUNNEL_IP: tunnelIp, HUB_PUBLIC_KEY: hub.publicKey, HUB_ENDPOINT: `${hub.publicIp}:${hub.listenPort}`, MTU: 1420 },
      log
    );
  } finally {
    conn.end();
  }

  const node = {
    id,
    hubId: hub.id,
    name,
    host: creds.host,
    sshPort: creds.port,
    sshKey: box.encrypt(keys.privateKey),
    sshPublicKey: keys.publicKey,
    publicKey: results.public_key,
    tunnelIp,
    forwards,
    createdAt: new Date().toISOString(),
  };
  if (!node.publicKey) throw new Error('The node did not report its WireGuard key.');
  await store.kvPut(NODES, id, node);

  log('Adding the node to the hub …');
  await applyHub(store, hub, log);
  const status = await checkHandshake(hub, node, log);
  return { node: publicNode(node), connected: status };
}

async function checkHandshake(hub, node, log) {
  log('Waiting for the tunnel handshake …');
  const conn = await connectManaged(hub);
  try {
    const cmd = [
      'for i in $(seq 1 20); do',
      `  t=$(wg show ${IFACE} latest-handshakes | awk -v k=${ssh.shq(node.publicKey)} '$1==k{print $2}')`,
      '  if [ "${t:-0}" -gt 0 ]; then echo handshake-ok; break; fi',
      '  sleep 1',
      'done',
      `ping -c 3 -W 2 ${node.tunnelIp} >/dev/null 2>&1 && echo ping-ok || echo ping-fail`,
    ].join('\n');
    const r = await ssh.exec(conn, `bash -c ${ssh.shq(cmd)}`);
    const hs = r.out.includes('handshake-ok');
    const ping = r.out.includes('ping-ok');
    if (hs && ping) log(`Tunnel is up: the hub reaches ${node.name} at ${node.tunnelIp}.`);
    else if (hs) log(`Handshake OK, but ${node.tunnelIp} did not answer ping (a firewall on the node may block ICMP — forwarding can still work).`);
    else log(`No handshake yet. Check that UDP ${hub.listenPort} is open on the hub (also in your provider's firewall).`);
    return hs;
  } finally {
    conn.end();
  }
}

async function updateNode(store, id, body, log) {
  const node = await store.kvGet(NODES, id);
  if (!node) throw new UserError('Node not found.');
  const hub = await store.kvGet(HUBS, node.hubId);
  if (!hub) throw new UserError('Hub not found.');
  const others = (await store.kvList(NODES)).filter((n) => n.hubId === hub.id && n.id !== id);
  const name = body.name != null ? String(body.name).trim() : node.name;
  if (!RE.name.test(name)) throw new UserError('Check the highlighted fields', { name: 'Letters, numbers, space . _ - (max 40)' });
  node.forwards = normalizeForwards(body.forwards, hub, others);
  node.name = name;
  await store.kvPut(NODES, id, node);
  log(`Saving ${node.forwards.length} forward(s) for ${node.name} …`);
  await applyHub(store, hub, log);
  return publicNode(node);
}

async function removeNode(store, id, log) {
  const node = await store.kvGet(NODES, id);
  if (!node) throw new UserError('Node not found.');
  const hub = await store.kvGet(HUBS, node.hubId);
  try {
    const conn = await connectManaged(node);
    const cmd = [
      `systemctl disable --now wg-quick@${IFACE} >/dev/null 2>&1 || true`,
      `rm -f /etc/wireguard/${IFACE}.conf /etc/wireguard/${IFACE}.key /etc/dreamnodes/tunnel-node.sh`,
      `sed -i '/dreamnodes-control-${node.id}$/d' ~/.ssh/authorized_keys`,
    ].join('\n');
    await ssh.exec(conn, `bash -c ${ssh.shq(cmd)}`);
    conn.end();
    log(`Removed the tunnel from ${node.name}.`);
  } catch (e) {
    log(`Could not reach ${node.name} to clean it up (${e.message}). Removing it from the hub anyway.`);
  }
  await store.kvDelete(NODES, id);
  if (hub) await applyHub(store, hub, log);
  return { ok: true };
}

async function removeHub(store, id, log) {
  const hub = await store.kvGet(HUBS, id);
  if (!hub) throw new UserError('Hub not found.');
  const nodes = (await store.kvList(NODES)).filter((n) => n.hubId === id);
  if (nodes.length) throw new UserError(`Remove its ${nodes.length} node(s) first.`);
  try {
    const conn = await connectManaged(hub);
    const cmd = [
      `systemctl disable --now wg-quick@${IFACE} >/dev/null 2>&1 || true`,
      '[ -x /etc/dreamnodes/tunnel-rules.sh ] && /etc/dreamnodes/tunnel-rules.sh down || true',
      `rm -f /etc/wireguard/${IFACE}.conf /etc/wireguard/${IFACE}.key /etc/dreamnodes/tunnel-rules.sh`,
      `sed -i '/dreamnodes-control-${hub.id}$/d' ~/.ssh/authorized_keys`,
    ].join('\n');
    await ssh.exec(conn, `bash -c ${ssh.shq(cmd)}`);
    conn.end();
    log(`Removed the tunnel from ${hub.name}.`);
  } catch (e) {
    log(`Could not reach the hub to clean it up (${e.message}).`);
  }
  await store.kvDelete(HUBS, id);
  return { ok: true };
}

async function hubStatus(store, id) {
  const hub = await store.kvGet(HUBS, id);
  if (!hub) throw new UserError('Hub not found.');
  const nodes = (await store.kvList(NODES)).filter((n) => n.hubId === id);
  const conn = await connectManaged(hub);
  try {
    const r = await ssh.exec(conn, `wg show ${IFACE} dump 2>&1; echo "::up::$(systemctl is-active wg-quick@${IFACE})"`);
    const up = (r.out.match(/::up::(\S+)/) || [])[1] === 'active';
    const peers = {};
    const lines = r.out.split('\n').filter((l) => l && !l.startsWith('::up::'));
    for (const line of lines.slice(1)) {
      const [pub, , endpoint, , handshake, rx, tx] = line.split('\t');
      peers[pub] = { endpoint, handshake: Number(handshake) || 0, rx: Number(rx) || 0, tx: Number(tx) || 0 };
    }
    const now = Math.floor(Date.now() / 1000);
    return {
      up,
      nodes: nodes.map((n) => {
        const p = peers[n.publicKey] || {};
        const age = p.handshake ? now - p.handshake : null;
        return { id: n.id, online: age != null && age < 180, lastHandshakeSecs: age, endpoint: p.endpoint || null, rx: p.rx || 0, tx: p.tx || 0 };
      }),
    };
  } finally {
    conn.end();
  }
}

async function listHubs(store) {
  const hubs = await store.kvList(HUBS);
  const nodes = await store.kvList(NODES);
  return hubs.map((h) => publicHub(h, nodes.filter((n) => n.hubId === h.id)));
}

module.exports = {
  UserError,
  listHubs,
  setupHub,
  addNode,
  updateNode,
  removeNode,
  removeHub,
  hubStatus,
  // exported for tests
  hubConfig,
  hubRules,
  normalizeForwards,
  nextTunnelIp,
};
