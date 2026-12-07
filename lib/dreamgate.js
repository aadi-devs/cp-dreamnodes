'use strict';
// DreamGate from the control panel: install it on a protected VPS, manage its routes
// (domain / port / IP -> backend server), watch it live and update it.
//
// The panel never talks to DreamGate's admin API over the internet. Every action goes
// over SSH (the tunnel hub's stored key, or a key the panel installs), and the admin API
// is called on the server itself at 127.0.0.1. The admin token never leaves the server.

const crypto = require('crypto');
const ssh = require('./ssh');
const box = require('./secretbox');
const wg = require('./wireguard');
const wgscan = require('./wgscan');
const SCRIPTS = require('./scripts.generated');
const { validateRoute } = require('../dreamgate/lib/admin');
const { routeKey, normPorts, portText } = require('../dreamgate/lib/routes');

const { UserError } = wg;
const GATEWAYS = 'dg_gateways';
const HUBS = 'wg_hubs';
const DIR = '/opt/dreamgate';
const BUNDLED = SCRIPTS.dreamgate;
const LOG_LEVELS = ['info', 'verbose', 'quiet'];

// Runs on the server: calls DreamGate's local admin API with the token from its config.
// Inputs via env (DG_METHOD, DG_PATH, DG_BODY base64); prints one JSON line.
const API_JS = `
const fs = require('fs');
let c;
try { c = JSON.parse(fs.readFileSync('${DIR}/config.json', 'utf8')); }
catch (e) { console.log(JSON.stringify({ status: 0, error: 'not-installed' })); process.exit(0); }
const host = c.adminHost && c.adminHost !== '0.0.0.0' ? c.adminHost : '127.0.0.1';
const body = process.env.DG_BODY ? Buffer.from(process.env.DG_BODY, 'base64').toString() : undefined;
fetch('http://' + host + ':' + (c.adminPort || 8090) + process.env.DG_PATH, {
  method: process.env.DG_METHOD || 'GET',
  headers: { Authorization: 'Bearer ' + (c.adminToken || ''), 'Content-Type': 'application/json' },
  body,
  signal: AbortSignal.timeout(10000),
})
  .then(async (r) => console.log(JSON.stringify({ status: r.status, body: await r.json().catch(() => null) })))
  .catch((e) => console.log(JSON.stringify({ status: 0, error: e.cause ? e.cause.code || e.message : e.message })));
`;
const DGAPI_FN = `dgapi(){ DG_METHOD="$1" DG_PATH="$2" DG_BODY="\${3:-}" node -e ${ssh.shq(API_JS)}; }`;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
function publicGateway(g, hubs = []) {
  const hub = g.hubId ? hubs.find((h) => h.id === g.hubId) : null;
  return {
    id: g.id,
    name: g.name,
    host: g.host,
    sshPort: g.sshPort,
    hubId: g.hubId || null,
    hubName: hub ? hub.name : null,
    hubIps: hub ? hub.publicIps : [],
    createdAt: g.createdAt,
  };
}

async function getGateway(store, id) {
  const g = await store.kvGet(GATEWAYS, id);
  if (!g) throw new UserError('Gateway not found.');
  return g;
}

/** Connect with the hub's key (gateway added from a tunnel hub) or the gateway's own key. */
async function connectGateway(store, g) {
  if (g.credRef) return require('./vault').connect(store, g.credRef);
  if (g.hubId) {
    const hub = await store.kvGet(HUBS, g.hubId);
    if (!hub) throw new UserError('The tunnel hub this gateway was added from has been removed. Remove the gateway and add it again with the root password.');
    return wg.connectManaged(hub);
  }
  return ssh.connect({ host: g.host, port: g.sshPort, username: 'root', privateKey: box.decrypt(g.sshKey) });
}

async function withConn(store, g, fn) {
  const conn = await connectGateway(store, g);
  try {
    return await fn(conn);
  } finally {
    conn.end();
  }
}

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64');

/** Call DreamGate's admin API on the server. */
async function callApi(conn, method, path, body) {
  const cmd = `${DGAPI_FN}\ndgapi ${ssh.shq(method)} ${ssh.shq(path)} ${body ? ssh.shq(b64(body)) : "''"}`;
  const r = await ssh.exec(conn, `bash -c ${ssh.shq(cmd)}`);
  let res;
  try {
    res = JSON.parse(r.out.trim().split('\n').pop());
  } catch {
    throw new Error(`Unexpected answer from the server: ${r.out.trim().slice(0, 200) || '(nothing — is Node.js installed?)'}`);
  }
  if (res.error === 'not-installed') throw new UserError('DreamGate is not installed on this server.');
  if (res.status === 0) {
    throw new Error(
      /ECONNREFUSED/.test(res.error || '')
        ? 'DreamGate is not running (its admin API did not answer). Try Restart, and check the live log.'
        : `Could not reach DreamGate on the server: ${res.error}`
    );
  }
  if (res.status === 401) throw new Error('DreamGate rejected the admin token in its config.json. Was the token edited by hand?');
  return res;
}

/** Upload the bundled DreamGate app into a temp dir; returns the dir. */
async function uploadApp(conn) {
  const dir = `/root/.dreamgate-${crypto.randomBytes(4).toString('hex')}`;
  await ssh.exec(conn, `mkdir -p -m 700 ${dir}/lib ${dir}/scripts`);
  for (const [rel, body] of Object.entries(BUNDLED.files)) {
    await ssh.writeFile(conn, `${dir}/${rel}`, body, rel.endsWith('.sh') ? 0o700 : 0o644);
  }
  return dir;
}

/** Run a command, sending each output line to log as it arrives. Hides the admin token. */
async function runLogged(conn, command, log) {
  let partial = '';
  let hideNext = false;
  const emit = (raw) => {
    const line = raw.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').replace(/\r/g, '').trimEnd();
    if (!line.trim()) return;
    if (hideNext) {
      hideNext = false;
      log('    (admin token hidden — it stays on the server in /opt/dreamgate/config.json)');
      return;
    }
    if (/admin token/i.test(line)) hideNext = true;
    log(line);
  };
  const { code, dropped } = await ssh.execStream(conn, command, {
    onData: (d) => {
      partial += d;
      const lines = partial.split('\n');
      partial = lines.pop();
      lines.forEach(emit);
    },
  });
  if (partial) emit(partial);
  if (dropped) throw new Error('The SSH connection closed while the command was running.');
  return code;
}

async function isInstalled(conn) {
  const r = await ssh.exec(conn, `test -f ${DIR}/config.json && echo yes || echo no`);
  return r.out.trim() === 'yes';
}

async function serviceCheck(conn) {
  const r = await ssh.exec(
    conn,
    `sleep 2; systemctl is-active dreamgate 2>/dev/null; node -p "require('${DIR}/package.json').version" 2>/dev/null; journalctl -u dreamgate -n 6 --no-pager -o cat 2>/dev/null`
  );
  const [state, version, ...tail] = r.out.split('\n');
  return { active: state.trim() === 'active', version: (version || '').trim(), tail: tail.filter(Boolean) };
}

// ---------------------------------------------------------------------------
// gateways
// ---------------------------------------------------------------------------
async function listGateways(store) {
  const [gws, hubs] = await Promise.all([store.kvList(GATEWAYS), store.kvList(HUBS)]);
  return { latest: BUNDLED.version, gateways: gws.map((g) => publicGateway(g, hubs)) };
}

async function addGateway(store, body, log) {
  const id = wg.newId('gw');
  const name = String(body.name || '').trim() || 'DreamGate';
  const listenPort = Number(body.listenPort) || 25565;
  const fields = {};
  if (!wg.RE.name.test(name)) fields.name = 'Letters, numbers, space . _ - (max 40)';
  if (!Number.isInteger(listenPort) || listenPort < 1 || listenPort > 65535) fields.listenPort = '1–65535';

  let conn;
  let record;
  if (body.hubId) {
    if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
    const hub = await store.kvGet(HUBS, body.hubId);
    if (!hub) throw new UserError('That tunnel hub no longer exists.', { hubId: 'Pick a hub' });
    record = { id, name, host: hub.host, sshPort: hub.sshPort, hubId: hub.id, sshKey: null, sshPublicKey: null };
  } else if (body.credRef) {
    if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
    const l = await require('./vault').loginRecord(store, String(body.credRef));
    record = { id, name, host: l.host, sshPort: l.port, hubId: null, credRef: l.ref, sshKey: l.sshKey, sshPublicKey: null };
  } else {
    const { fields: f2, creds } = wg.parseCreds(body);
    Object.assign(fields, f2);
    if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
    record = { id, name, host: creds.host, sshPort: creds.port, hubId: null, creds };
  }
  const dup = (await store.kvList(GATEWAYS)).find((g) => g.host === record.host);
  if (dup) throw new UserError(`${record.host} is already added as gateway “${dup.name}”.`);

  log(`Connecting to root@${record.host}:${record.sshPort} …`);
  if (record.credRef) {
    conn = await connectGateway(store, record);
    log('Logged in with the saved login from Credentials.');
  } else if (record.hubId) {
    conn = await connectGateway(store, record);
    log('Logged in with the tunnel hub’s stored key.');
  } else {
    conn = await wg.connectRoot(record.creds);
    const keys = await wg.installKey(conn, `dreamnodes-dreamgate-${id}`, log);
    record.sshKey = box.encrypt(keys.privateKey);
    record.sshPublicKey = keys.publicKey;
    delete record.creds;
  }

  try {
    if (await isInstalled(conn)) {
      const s = await serviceCheck(conn);
      log(`DreamGate ${s.version || '(unknown version)'} is already installed here — connecting to it without changes.`);
      if (!s.active) log('WARNING: the dreamgate service is not running. Use Restart after this, and check the live log.');
    } else {
      log(`Installing DreamGate ${BUNDLED.version} (players connect on port ${listenPort}) …`);
      const dir = await uploadApp(conn);
      const code = await runLogged(conn, `DG_LISTEN_PORT=${listenPort} bash ${dir}/scripts/install.sh 2>&1; c=$?; rm -rf ${dir}; exit $c`, log);
      if (code !== 0) {
        throw new UserError(
          `DreamGate did not start (exit ${code}). If something else already uses port ${listenPort} (e.g. Velocity), pick another player port — see the log above.`
        );
      }
    }
  } finally {
    conn.end();
  }

  record.createdAt = new Date().toISOString();
  await store.kvPut(GATEWAYS, id, record);
  log(`Gateway “${name}” added.`);
  return publicGateway(record, await store.kvList(HUBS));
}

async function removeGateway(store, id, log) {
  const g = await getGateway(store, id);
  if (g.sshPublicKey) {
    try {
      await withConn(store, g, (conn) =>
        ssh.exec(conn, `f=~/.ssh/authorized_keys; [ -f $f ] && grep -vxF ${ssh.shq(g.sshPublicKey)} $f > $f.dn-tmp; [ -f $f.dn-tmp ] && cat $f.dn-tmp > $f; rm -f $f.dn-tmp`)
      );
      log('Removed the control panel SSH key from the server.');
    } catch (e) {
      log(`Could not remove the panel's SSH key (${e.message}) — removing the gateway anyway.`);
    }
  }
  await store.kvDelete(GATEWAYS, id);
  log(`Removed “${g.name}” from the panel. DreamGate keeps running on ${g.host} with its routes.`);
  return { ok: true };
}

/** One snapshot for the page and the live console. */
async function gatewayState(store, id, since) {
  const g = await getGateway(store, id);
  const sinceTs = Number(since) > 0 ? Math.floor(Number(since)) : Math.floor(Date.now() / 1000) - 600;
  const cmd = [
    DGAPI_FN,
    'echo "=== time ==="; date +%s',
    `echo "=== installed ==="; test -f ${DIR}/config.json && echo yes || echo no`,
    `echo "=== version ==="; node -p "require('${DIR}/package.json').version" 2>/dev/null`,
    'echo "=== service ==="; systemctl is-active dreamgate 2>/dev/null',
    `echo "=== config ==="; node -e "const c=require('${DIR}/config.json');console.log(JSON.stringify({listenPort:c.listenPort,logLevel:c.logLevel||'info',adminPort:c.adminPort||8090,kickMessage:c.kickMessage||''}))" 2>/dev/null`,
    `echo "=== status ==="; [ -f ${DIR}/config.json ] && dgapi GET /api/status`,
    `echo "=== routes ==="; [ -f ${DIR}/config.json ] && dgapi GET /api/routes`,
    "echo \"=== ips ===\"; ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1",
    'echo "=== ufw ==="; command -v ufw >/dev/null && ufw status 2>/dev/null | head -1',
    `echo "=== journal ==="; journalctl -u dreamgate --since "@${sinceTs}" --no-pager -o short-iso 2>/dev/null | grep -v '^-- ' | tail -150`,
  ].join('\n');
  const out = await withConn(store, g, async (conn) => (await ssh.exec(conn, `bash -c ${ssh.shq(cmd)}`)).out);
  const s = wgscan.sections(out);
  const one = (k) => ((s[k] || [])[0] || '').trim();
  const json = (k) => {
    try {
      const v = JSON.parse(one(k));
      return v && v.status ? v.body : v;
    } catch {
      return null;
    }
  };
  const installed = one('installed') === 'yes';
  const version = one('version');
  const status = installed ? json('status') : null;
  const routes = installed ? json('routes') : null;
  const newer = (a, b) => {
    const pa = String(a).split('.').map(Number);
    const pb = String(b).split('.').map(Number);
    for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0);
    return false;
  };
  return {
    time: Number(one('time')) || Math.floor(Date.now() / 1000),
    installed,
    version,
    latest: BUNDLED.version,
    updateAvailable: installed && (!version || newer(BUNDLED.version, version)),
    serviceActive: one('service') === 'active',
    config: json('config'),
    stats: status && status.stats,
    ports: (status && status.ports) || [],
    portTotals: (status && status.portTotals) || null,
    udpPorts: (status && status.udpPorts) || [],
    udpTotals: (status && status.udpTotals) || null,
    routes: (routes && routes.routes) || [],
    defaultRoute: routes ? routes.default : null,
    apiError: installed && one('service') === 'active' && !status ? 'DreamGate is running but its admin API did not answer.' : null,
    ips: s.ips || [],
    ufwActive: /Status: active/.test(one('ufw')),
    journal: s.journal || [],
  };
}

// ---------------------------------------------------------------------------
// routes
// ---------------------------------------------------------------------------
async function saveRoute(store, id, body, log) {
  const g = await getGateway(store, id);
  const { errors, route } = validateRoute(body || {});
  if (Object.keys(errors).length) {
    const fields = { ...errors };
    if (fields.match) fields.host = fields.match; // show it under the domain field
    throw new UserError(errors.match || 'Check the highlighted fields', fields);
  }
  const original = body.original && typeof body.original === 'object' ? body.original : null;
  return withConn(store, g, async (conn) => {
    const r = await callApi(conn, 'POST', '/api/routes', route);
    if (r.status === 400) throw new UserError((r.body && r.body.error) || 'DreamGate rejected the route', r.body && r.body.fields);
    if (r.status !== 200) throw new Error((r.body && r.body.error) || `DreamGate answered ${r.status}`);
    log(`Saved route “${route.name}”.`);
    if (original && routeKey(original) !== routeKey(route)) {
      const q = new URLSearchParams();
      for (const k of ['host', 'port', 'ip']) if (original[k]) q.set(k, original[k]);
      await callApi(conn, 'DELETE', `/api/routes?${q}`);
      log('Removed the old version of the route.');
    }
    let ufwOpened = false;
    let portRange = null;
    const pr = route.port ? normPorts(route.port) : null;
    if (pr) {
      const ufwSpec = pr.from === pr.to ? `${pr.from}/tcp` : `${pr.from}:${pr.to}/tcp`;
      // Linux picks outgoing (ephemeral) ports from ip_local_port_range, 32768-60999 by default.
      // A route range overlapping it fights the OS for ports, so move that range above ours.
      const sh = [
        `if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then ufw allow ${ufwSpec} >/dev/null && ${route.udp ? `ufw allow ${ufwSpec.replace('/tcp', '/udp')} >/dev/null && ` : ''}echo UFW_OPENED; fi`,
        'read lo hi < /proc/sys/net/ipv4/ip_local_port_range',
        `if [ ${pr.to} -ge "$lo" ] && [ ${pr.from} -le "$hi" ]; then`,
        `  nlo=${pr.to + 1}; nhi=65000`,
        '  if [ $((nhi - nlo)) -ge 10000 ]; then',
        '    echo "net.ipv4.ip_local_port_range = $nlo $nhi" > /etc/sysctl.d/99-dreamgate.conf',
        '    sysctl -q -p /etc/sysctl.d/99-dreamgate.conf && echo "EPHEMERAL_MOVED $lo-$hi $nlo-$nhi"',
        '  else echo "EPHEMERAL_CLASH $lo-$hi"; fi',
        'fi',
      ].join('\n');
      const u = await ssh.exec(conn, `bash -c ${ssh.shq(sh)}`);
      ufwOpened = /UFW_OPENED/.test(u.out);
      if (ufwOpened) log(`Opened ${ufwSpec}${route.udp ? ` and ${ufwSpec.replace('/tcp', '/udp')}` : ''} in ufw on the server.`);
      const mv = u.out.match(/EPHEMERAL_MOVED (\S+) (\S+)/);
      if (mv) {
        portRange = mv[2];
        log(`Moved Linux's outgoing-connection ports from ${mv[1]} to ${mv[2]} so they don't collide with ${portText(pr)} (saved in /etc/sysctl.d/99-dreamgate.conf). Ports that were busy are picked up automatically within a minute.`);
      }
      const cl = u.out.match(/EPHEMERAL_CLASH (\S+)/);
      if (cl) log(`WARNING: ${portText(pr)} overlaps Linux's outgoing-connection ports (${cl[1]}) and there's no room to move them. Some ports in the range may be busy now and then; end the range below 55000 to avoid this.`);
    }
    return { route, ufwOpened, portRange };
  });
}

async function deleteRoute(store, id, match, log) {
  const g = await getGateway(store, id);
  const q = new URLSearchParams();
  for (const k of ['host', 'port', 'ip']) if (match[k]) q.set(k, String(match[k]));
  if (![...q.keys()].length) throw new UserError('Which route? (domain, port or IP missing)');
  return withConn(store, g, async (conn) => {
    const r = await callApi(conn, 'DELETE', `/api/routes?${q}`);
    if (r.status === 404) throw new UserError('That route is already gone — refresh the page.');
    if (r.status !== 200) throw new Error((r.body && r.body.error) || `DreamGate answered ${r.status}`);
    log('Route deleted.');
    return { ok: true };
  });
}

// ---------------------------------------------------------------------------
// maintenance
// ---------------------------------------------------------------------------
async function updateGateway(store, id, log) {
  const g = await getGateway(store, id);
  return withConn(store, g, async (conn) => {
    if (!(await isInstalled(conn))) throw new UserError('DreamGate is not installed on this server.');
    log(`Uploading DreamGate ${BUNDLED.version} …`);
    const dir = await uploadApp(conn);
    const code = await runLogged(
      conn,
      [
        'set -e',
        `cp -a ${dir}/index.js ${dir}/lib ${dir}/package.json ${DIR}/`,
        `chown -R dreamgate:dreamgate ${DIR}`,
        `rm -rf ${dir}`,
        'echo "Restarting dreamgate …"',
        // room for big port ranges: one file handle per port plus two per player
        "sed -i 's/^LimitNOFILE=.*/LimitNOFILE=1048576/' /etc/systemd/system/dreamgate.service",
        'systemctl daemon-reload',
        'systemctl restart dreamgate',
      ].join(' && '),
      log
    );
    if (code !== 0) throw new Error(`Update failed (exit ${code}).`);
    const s = await serviceCheck(conn);
    s.tail.forEach((l) => log(`  ${l}`));
    if (!s.active) throw new Error('DreamGate did not come back up after the update — see the log lines above.');
    log(`DreamGate ${s.version} is running. Config and routes were kept.`);
    return { version: s.version };
  });
}

async function restartGateway(store, id, log) {
  const g = await getGateway(store, id);
  return withConn(store, g, async (conn) => {
    log('Restarting dreamgate …');
    await ssh.exec(conn, 'systemctl restart dreamgate');
    const s = await serviceCheck(conn);
    s.tail.forEach((l) => log(`  ${l}`));
    if (!s.active) throw new Error('DreamGate did not start — see the log lines above.');
    log('DreamGate is running.');
    return { ok: true };
  });
}

async function updateSettings(store, id, body, log) {
  const g = await getGateway(store, id);
  const logLevel = String(body.logLevel || '');
  if (!LOG_LEVELS.includes(logLevel)) throw new UserError('Log level must be info, verbose or quiet.');
  return withConn(store, g, async (conn) => {
    const js = `const fs=require('fs');const f='${DIR}/config.json';const c=JSON.parse(fs.readFileSync(f,'utf8'));c.logLevel=${JSON.stringify(logLevel)};fs.writeFileSync(f,JSON.stringify(c,null,2));`;
    const r = await ssh.exec(conn, `node -e ${ssh.shq(js)} && systemctl restart dreamgate`);
    if (r.code !== 0) throw new Error(`Could not change the setting: ${r.out.trim()}`);
    const s = await serviceCheck(conn);
    if (!s.active) throw new Error('DreamGate did not come back up after the change.');
    log(`Log level is now “${logLevel}”${logLevel === 'verbose' ? ' — every player join is logged' : ''}.`);
    return { logLevel };
  });
}

/** The routes on a gateway, straight from DreamGate. */
async function listRoutes(store, id) {
  const g = await getGateway(store, id);
  return withConn(store, g, async (conn) => {
    const r = await callApi(conn, 'GET', '/api/routes');
    if (r.status !== 200) throw new Error((r.body && r.body.error) || `DreamGate answered ${r.status}`);
    return (r.body && r.body.routes) || [];
  });
}

module.exports = {
  listGateways,
  listRoutes,
  getGateway,
  addGateway,
  removeGateway,
  gatewayState,
  saveRoute,
  deleteRoute,
  updateGateway,
  restartGateway,
  updateSettings,
  withGateway: (store, g, fn) => withConn(store, g, fn), // SSH to a gateway (used by auto-protect's timer)
  // for tests
  API_JS,
  DGAPI_FN,
};
