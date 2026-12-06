'use strict';
// Credentials: one place for every login and key the control panel uses.
//
// Servers: a root password is used once to install the panel's SSH key; only the key is
// kept (encrypted). Logins the panel already had before this page existed (tunnel hubs and
// nodes, DreamGate gateways, Protection's panel/node logins) are listed here too and can be
// picked anywhere, so nothing has to be entered twice.
//
// Every feature connects through vault.connect(store, ref), where ref names the login:
//   m:<id>     a server added on the Credentials page
//   hub:<id>   a WireGuard hub's key        wgn:<id>  a tunnel node's key
//   gw:<id>    a DreamGate gateway's key    shp       Protection's panel-server login
//   shn:<id>   Protection's login for a Pterodactyl node

const crypto = require('crypto');
const ssh = require('./ssh');
const box = require('./secretbox');
const wg = require('./wireguard');

const { UserError } = wg;
const SERVERS = 'cred_servers';
const META = 'cred_meta';
const ROLES = ['shield', 'node', 'panel'];
const ROLE_NAME = { shield: 'Magic Transit / DDoS protection VPS', node: 'node', panel: 'panel server' };

// ---------------------------------------------------------------------------
// every SSH login, wherever it is stored
// ---------------------------------------------------------------------------
async function allLogins(store) {
  const [mine, hubs, wnodes, gws, shMeta, shNodes] = await Promise.all([
    store.kvList(SERVERS),
    store.kvList('wg_hubs'),
    store.kvList('wg_nodes'),
    store.kvList('dg_gateways'),
    store.kvGet('sh_meta', 'settings').catch(() => null),
    store.kvList('sh_nodes').catch(() => []),
  ]);
  const out = [];
  for (const m of mine) out.push({ ref: `m:${m.id}`, name: m.name, host: m.host, port: m.port, key: m.sshKey, source: 'credentials', record: m });
  for (const h of hubs) out.push({ ref: `hub:${h.id}`, name: h.name, host: h.host, port: h.sshPort, key: h.sshKey, source: 'tunnel hub', usedBy: `Tunnel hub “${h.name}”` });
  for (const n of wnodes) out.push({ ref: `wgn:${n.id}`, name: n.name, host: n.host, port: n.sshPort, key: n.sshKey, source: 'tunnel node', usedBy: `Tunnel node “${n.name}”` });
  for (const g of gws) {
    if (g.credRef) continue; // uses another login, listed there
    if (g.sshKey) out.push({ ref: `gw:${g.id}`, name: g.name, host: g.host, port: g.sshPort, key: g.sshKey, source: 'gateway', usedBy: `DreamGate “${g.name}”` });
  }
  if (shMeta && shMeta.panelSsh && shMeta.panelSsh.sshKey) out.push({ ref: 'shp', name: 'Panel server', host: shMeta.panelSsh.host, port: shMeta.panelSsh.port, key: shMeta.panelSsh.sshKey, source: 'protection' });
  for (const n of shNodes) if (n.ssh && n.ssh.sshKey) out.push({ ref: `shn:${n.pteroId}`, name: n.name || `node ${n.pteroId}`, host: n.ssh.host, port: n.ssh.port, key: n.ssh.sshKey, source: 'protection' });
  return out;
}

/** What uses which server (by host), for the list. */
async function usage(store) {
  const [hubs, wnodes, gws, shMeta, shNodes] = await Promise.all([
    store.kvList('wg_hubs'),
    store.kvList('wg_nodes'),
    store.kvList('dg_gateways'),
    store.kvGet('sh_meta', 'settings').catch(() => null),
    store.kvList('sh_nodes').catch(() => []),
  ]);
  const by = {};
  const add = (host, what) => (by[host] = by[host] || []).push(what);
  for (const h of hubs) add(h.host, `Tunnel hub “${h.name}”`);
  for (const n of wnodes) add(n.host, `Tunnel node “${n.name}”`);
  for (const g of gws) add(g.host, `DreamGate “${g.name}”`);
  const logins = await allLogins(store);
  const hostOf = (ref) => (logins.find((l) => l.ref === ref) || {}).host;
  if (shMeta && (shMeta.panelRef || shMeta.panelSsh)) add(shMeta.panelRef ? hostOf(shMeta.panelRef) : shMeta.panelSsh.host, 'Pterodactyl panel (IP aliases)');
  for (const n of shNodes) {
    if (n.credRef) add(hostOf(n.credRef), `Protection firewall for node “${n.name || n.pteroId}”`);
    else if (n.ssh) add(n.ssh.host, `Protection firewall for node “${n.name || n.pteroId}”`);
  }
  return by;
}

/** One entry per server (host), the Credentials-page login first. */
async function listServers(store) {
  const [logins, used] = await Promise.all([allLogins(store), usage(store)]);
  const byHost = new Map();
  for (const l of logins) {
    const e = byHost.get(l.host);
    if (!e) byHost.set(l.host, { ...l, refs: [l.ref] });
    else {
      e.refs.push(l.ref);
      if (l.source === 'credentials' && e.source !== 'credentials') Object.assign(e, { ...l, refs: e.refs });
    }
  }
  return [...byHost.values()].map((e) => {
    const usedBy = [...new Set(used[e.host] || [])];
    const det = (e.record && e.record.detected) || null;
    let roles = e.record && Array.isArray(e.record.roles) ? e.record.roles.filter((x) => ROLES.includes(x)) : null;
    if (!roles) {
      // older logins: only from what they are used for, never guessed from installed software.
      // A machine that runs DreamGate or a tunnel hub is a protection VPS, and nothing else unless you say so.
      const set = new Set();
      const shield = usedBy.some((u) => /^(Tunnel hub|DreamGate)/.test(u));
      if (shield) set.add('shield');
      if (usedBy.some((u) => /^Protection firewall/.test(u)) || (!shield && usedBy.some((u) => /^Tunnel node/.test(u)))) set.add('node');
      if (usedBy.some((u) => /Pterodactyl panel/.test(u))) set.add('panel');
      roles = [...set];
    }
    return { ref: e.ref, refs: e.refs, name: e.name, host: e.host, port: e.port, source: e.source, roles, detected: det, checkedAt: (e.record && e.record.checkedAt) || null, usedBy, addedAt: (e.record && e.record.addedAt) || null };
  });
}

async function resolve(store, ref) {
  const l = (await allLogins(store)).find((x) => x.ref === ref);
  if (!l) throw new UserError('That saved server login no longer exists — pick another one on the Credentials page.');
  return l;
}

/** SSH connection with a stored login. */
async function connect(store, ref) {
  const l = await resolve(store, ref);
  return ssh.connect({ host: l.host, port: l.port, username: 'root', privateKey: box.decrypt(l.key) });
}

/** The stored login as { host, port, sshKey (encrypted), sshPublicKey } to copy into a record. */
async function loginRecord(store, ref) {
  const l = await resolve(store, ref);
  return { host: l.host, port: l.port, sshKey: l.key, ref };
}

// ---------------------------------------------------------------------------
// servers added on the Credentials page
// ---------------------------------------------------------------------------
const DETECT = [
  'echo "os=$(. /etc/os-release 2>/dev/null; echo $PRETTY_NAME)"',
  'test -f /var/www/pterodactyl/artisan && echo panel=1',
  '(command -v wings >/dev/null || test -x /usr/local/bin/wings) && echo wings=1',
  'command -v docker >/dev/null && echo docker=1',
  'test -f /opt/dreamgate/config.json && echo dreamgate=1',
  'command -v wg >/dev/null && echo wireguard=1',
  "echo \"ips=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | tr '\\n' ' ')\"",
].join('; ');

function parseDetect(out) {
  const d = { panel: false, wings: false, docker: false, dreamgate: false, wireguard: false, os: '', ips: [] };
  for (const line of out.split('\n')) {
    const [k, ...v] = line.split('=');
    const val = v.join('=').trim();
    if (k === 'os') d.os = val;
    else if (k === 'ips') d.ips = val.split(/\s+/).filter(Boolean);
    else if (k in d) d[k] = val === '1';
  }
  return d;
}

async function addServer(store, body, log) {
  const role = ROLES.includes(body.role) ? body.role : null;
  if (!role) throw new UserError('Add it under Magic Transit VPS, Nodes or Panel.');
  const host = String(body.host || '').trim();
  const name = String(body.name || '').trim() || host;
  // already saved (here or by a tunnel/gateway): just put it in this category too
  const mine = (await store.kvList(SERVERS)).find((m) => m.host === host);
  if (mine) {
    const roles = [...new Set([...(mine.roles || []), role])];
    await store.kvPut(SERVERS, mine.id, { ...mine, roles });
    log(`${mine.name} (${host}) is already saved: now also listed as a ${ROLE_NAME[role]}. No password needed.`);
    return { ref: `m:${mine.id}`, name: mine.name, host, roles, existing: true };
  }
  const known = host && !body.password ? (await allLogins(store)).find((l) => l.host === host) : null;
  if (known) return adoptLogin(store, known, [role], name, log);
  const { fields, creds } = wg.parseCreds(body);
  if (!wg.RE.name.test(name)) fields.name = 'Letters, numbers, space . _ - (max 40)';
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
  const id = `srv${crypto.randomBytes(5).toString('hex')}`;
  log(`Connecting to root@${creds.host}:${creds.port} …`);
  const conn = await wg.connectRoot(creds);
  let keys;
  let detected;
  try {
    keys = await wg.installKey(conn, `dreamnodes-credentials-${id}`, log);
    detected = parseDetect((await ssh.exec(conn, `bash -c ${ssh.shq(DETECT)}`)).out);
  } finally {
    conn.end();
  }
  const rec = { id, name, host: creds.host, port: creds.port, sshKey: box.encrypt(keys.privateKey), sshPublicKey: keys.publicKey, roles: [role], detected, checkedAt: new Date().toISOString(), addedAt: new Date().toISOString() };
  await store.kvPut(SERVERS, id, rec);
  log(`Saved “${name}” as a ${ROLE_NAME[role]}. Found: ${describe(detected)}. The root password was not stored.`);
  return { ref: `m:${id}`, name, host: rec.host, detected, roles: rec.roles };
}

/** Turn a login a tunnel/gateway already had into a Credentials entry (same key, no password). */
async function adoptLogin(store, l, roles, name, log) {
  const id = `srv${crypto.randomBytes(5).toString('hex')}`;
  let detected = null;
  try {
    const conn = await ssh.connect({ host: l.host, port: l.port, username: 'root', privateKey: box.decrypt(l.key) });
    try {
      detected = parseDetect((await ssh.exec(conn, `bash -c ${ssh.shq(DETECT)}`)).out);
    } finally {
      conn.end();
    }
  } catch (e) {
    log(`Couldn’t log in to ${l.host} right now (${e.message}); saved anyway.`);
  }
  const rec = { id, name: name && name !== l.host ? name : l.name, host: l.host, port: l.port, sshKey: l.key, sshPublicKey: null, roles, detected, from: l.ref, checkedAt: detected ? new Date().toISOString() : null, addedAt: new Date().toISOString() };
  await store.kvPut(SERVERS, id, rec);
  log(`Using the login the panel already had for ${l.host}: saved as a ${roles.map((x) => ROLE_NAME[x]).join(' and ')}, no password needed.`);
  return { ref: `m:${id}`, name: rec.name, host: rec.host, detected, roles };
}

/** Put a server in exactly these sections (a move). */
async function setRoles(store, ref, roles, log) {
  roles = [...new Set((roles || []).filter((x) => ROLES.includes(x)))];
  if (!roles.length) throw new UserError('Pick a section.');
  let rec = ref.startsWith('m:') ? await store.kvGet(SERVERS, ref.slice(2)) : null;
  if (!rec) {
    const l = await resolve(store, ref);
    rec = (await store.kvList(SERVERS)).find((m) => m.host === l.host);
    if (!rec) return adoptLogin(store, l, roles, l.name, log);
  }
  await store.kvPut(SERVERS, rec.id, { ...rec, roles });
  log(`${rec.name} is now under: ${roles.map((x) => ROLE_NAME[x]).join(', ')}.`);
  return { ok: true, roles };
}

/** Add a server to a category, or take it out (dropping its last category forgets it). */
async function setRole(store, ref, role, on, log) {
  if (!ROLES.includes(role)) throw new UserError('Unknown category.');
  let rec = ref.startsWith('m:') ? await store.kvGet(SERVERS, ref.slice(2)) : null;
  if (!rec) {
    const l = await resolve(store, ref);
    const mine = (await store.kvList(SERVERS)).find((m) => m.host === l.host);
    if (mine) rec = mine;
    else {
      if (!on) {
        log('Nothing to take out: this login belongs to a tunnel or gateway. Remove it there.');
        return { ok: true };
      }
      const listed = (await listServers(store)).find((x) => x.host === l.host);
      return adoptLogin(store, l, [...new Set([...((listed && listed.roles) || []), role])], l.name, log);
    }
  }
  // servers saved before categories existed: start from the categories they are shown in
  const listed = Array.isArray(rec.roles) ? null : (await listServers(store)).find((x) => x.host === rec.host);
  const roles = new Set(Array.isArray(rec.roles) ? rec.roles : (listed && listed.roles) || []);
  if (on) roles.add(role);
  else roles.delete(role);
  if (!roles.size) return removeServer(store, `m:${rec.id}`, log);
  await store.kvPut(SERVERS, rec.id, { ...rec, roles: [...roles] });
  log(`${rec.name}: ${on ? 'added to' : 'taken out of'} ${ROLE_NAME[role]}s.`);
  return { ok: true, roles: [...roles] };
}

function describe(d) {
  const parts = [d.os || 'Linux'];
  if (d.panel) parts.push('Pterodactyl panel');
  if (d.wings) parts.push('Wings');
  if (d.dreamgate) parts.push('DreamGate');
  if (d.wireguard) parts.push('WireGuard');
  return parts.join(', ');
}

async function testServer(store, ref, log) {
  const conn = await connect(store, ref);
  let detected;
  try {
    detected = parseDetect((await ssh.exec(conn, `bash -c ${ssh.shq(DETECT)}`)).out);
  } finally {
    conn.end();
  }
  log(`Login works. Found: ${describe(detected)}.`);
  if (ref.startsWith('m:')) {
    const rec = await store.kvGet(SERVERS, ref.slice(2));
    if (rec) await store.kvPut(SERVERS, rec.id, { ...rec, detected, checkedAt: new Date().toISOString() });
  }
  return { detected };
}

async function renameServer(store, ref, body) {
  if (!ref.startsWith('m:')) throw new UserError('Only servers added on this page can be renamed here.');
  const rec = await store.kvGet(SERVERS, ref.slice(2));
  if (!rec) throw new UserError('Not found.');
  const name = String(body.name || '').trim();
  if (!wg.RE.name.test(name)) throw new UserError('Check the name', { name: 'Letters, numbers, space . _ - (max 40)' });
  await store.kvPut(SERVERS, rec.id, { ...rec, name });
  return { ok: true };
}

async function removeServer(store, ref, log) {
  if (!ref.startsWith('m:')) throw new UserError('This login belongs to a tunnel, gateway or node: remove it there.');
  const rec = await store.kvGet(SERVERS, ref.slice(2));
  if (!rec) throw new UserError('Not found.');
  const used = (await usage(store))[rec.host] || [];
  const refUsers = [
    ...(await store.kvList('dg_gateways')).filter((g) => g.credRef === ref).map((g) => `DreamGate “${g.name}”`),
    ...(await store.kvList('wg_hubs')).filter((h) => h.credRef === ref).map((h) => `Tunnel hub “${h.name}”`),
    ...(await store.kvList('wg_nodes')).filter((n) => n.credRef === ref).map((n) => `Tunnel node “${n.name}”`),
  ];
  if (refUsers.length) throw new UserError(`Still used by ${refUsers.join(', ')}. Remove those first.`);
  if (!rec.sshPublicKey) {
    await store.kvDelete(SERVERS, rec.id);
    log(`Forgot ${rec.name}. Its login came from ${rec.from ? 'a tunnel or gateway' : 'elsewhere'} and stays there.`);
    return { ok: true };
  }
  try {
    const conn = await connect(store, ref);
    await ssh.exec(conn, `sed -i '/dreamnodes-credentials-${rec.id}$/d' ~/.ssh/authorized_keys`);
    conn.end();
    log(`Removed the panel’s key from ${rec.host}.`);
  } catch (e) {
    log(`Couldn’t reach ${rec.host} to remove the key (${e.message}); forgetting it anyway.`);
  }
  await store.kvDelete(SERVERS, rec.id);
  if (used.length) log(`Note: ${used.join(', ')} still use their own saved login for this server.`);
  return { ok: true };
}

// ---------------------------------------------------------------------------
// API tokens
// ---------------------------------------------------------------------------
async function getMeta(store) {
  return (await store.kvGet(META, 'main')) || {};
}
function tail(enc) {
  try {
    const k = box.decrypt(enc);
    return k ? `…${k.slice(-4)}` : null;
  } catch {
    return '(unreadable)';
  }
}

async function cloudflareToken(store) {
  const m = await getMeta(store);
  return m.cloudflareToken ? box.decrypt(m.cloudflareToken) : null;
}

async function saveCloudflare(store, body, log) {
  const m = await getMeta(store);
  if (body.remove) {
    delete m.cloudflareToken;
    await store.kvPut(META, 'main', m);
    log('Cloudflare token removed.');
    return { cloudflare: null };
  }
  const token = String(body.token || '').trim();
  if (!/^[A-Za-z0-9_-]{30,120}$/.test(token)) throw new UserError('That doesn’t look like a Cloudflare API token', { token: 'Cloudflare → My Profile → API Tokens → Create (Zone Read + DNS Edit)' });
  log('Checking the token with Cloudflare …');
  let res;
  try {
    res = await fetch('https://api.cloudflare.com/client/v4/user/tokens/verify', { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(15000) }).then((r) => r.json());
  } catch (e) {
    throw new Error(`Could not reach Cloudflare (${e.message}).`);
  }
  if (!res.success || (res.result && res.result.status !== 'active')) throw new UserError('Cloudflare says this token is not valid or not active.', { token: 'Not accepted by Cloudflare' });
  m.cloudflareToken = box.encrypt(token);
  m.cloudflareCheckedAt = new Date().toISOString();
  await store.kvPut(META, 'main', m);
  log('Cloudflare token works and is saved.');
  return { cloudflare: tail(m.cloudflareToken) };
}

async function overview(store) {
  const m = await getMeta(store);
  return {
    servers: await listServers(store),
    cloudflare: m.cloudflareToken ? { token: tail(m.cloudflareToken), checkedAt: m.cloudflareCheckedAt || null } : null,
  };
}

module.exports = { overview, listServers, allLogins, connect, loginRecord, resolve, addServer, setRole, setRoles, testServer, renameServer, removeServer, saveCloudflare, cloudflareToken, parseDetect, SERVERS, ROLES };
