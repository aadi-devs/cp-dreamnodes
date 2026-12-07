'use strict';
// node test/shield.test.js — Protection end to end against a fake Pterodactyl panel and fake
// gateways (DreamGate's own route validation, no SSH), plus the config editors and the
// firewall script.
process.env.ENCRYPTION_KEY = 'test-key-for-shield-tests';
const assert = require('assert');
const http = require('http');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const cfg = require('../lib/shield-config');
const dg = require('../lib/dreamgate');
const shield = require('../lib/shield');
const { validateRoute } = require('../dreamgate/lib/admin');
const { routeKey } = require('../dreamgate/lib/routes');

let n = 0;
const ok = (name, c) => {
  assert.ok(c, name);
  n++;
  console.log('  ok ', name);
};

// ---------------- in-memory store ----------------
const mem = {};
const store = {
  kvGet: async (ns, id) => (mem[ns] || {})[id] || null,
  kvList: async (ns) => Object.values(mem[ns] || {}),
  kvPut: async (ns, id, v) => {
    (mem[ns] = mem[ns] || {})[id] = JSON.parse(JSON.stringify(v));
  },
  kvDelete: async (ns, id) => {
    delete (mem[ns] || {})[id];
  },
};

// ---------------- fake gateways (route tables, validated like DreamGate does) ----------------
const gwRoutes = { gwA: [], gwB: [] };
dg.saveRoute = async (_s, id, body) => {
  const { errors, route } = validateRoute(body);
  if (Object.keys(errors).length) throw new Error(`invalid route: ${JSON.stringify(errors)}`);
  gwRoutes[id] = gwRoutes[id].filter((r) => routeKey(r) !== routeKey(route)).concat(route);
  return { route };
};
dg.deleteRoute = async (_s, id, q) => {
  const before = gwRoutes[id].length;
  gwRoutes[id] = gwRoutes[id].filter((r) => routeKey(r) !== routeKey(q));
  if (before === gwRoutes[id].length) throw new Error('That route is already gone — refresh the page.');
  return { ok: true };
};
dg.listRoutes = async (_s, id) => gwRoutes[id].map((x) => ({ ...x, host: x.host || null, ip: x.ip || null, samePort: !/:\d+$/.test(x.backend) }));
const routeOn = (id, port) => gwRoutes[id].find((r) => String(r.port) === String(port));

// ---------------- fake Pterodactyl ----------------
const PAPER_GLOBAL = `_version: 29
proxies:
  bungee-cord:
    online-mode: true
  proxy-protocol: false
  velocity:
    enabled: false
    online-mode: true
    secret: ''
scoreboards:
  save-empty-scoreboard-teams: true
`;
const BACKEND_GLOBAL = PAPER_GLOBAL.replace('enabled: false', 'enabled: true');
const VELOCITY_TOML = `config-version = "2.7"
bind = "0.0.0.0:25565"
player-info-forwarding-mode = "NONE"
forwarding-secret-file = "forwarding.secret"
[servers]
lobby = "34.131.69.55:25601"
try = [ "lobby" ]
[advanced]
compression-threshold = 256
haproxy-protocol = false
tcp-fast-open = false
`;
const GEYSER_OLD = `bedrock:
  address: 0.0.0.0
  port: 25581
  clone-remote-port: false
  # Whether to enable PROXY protocol or not for clients.
  enable-proxy-protocol: false
  # A list of allowed PROXY protocol speaking proxy IP addresses/subnets.
  #proxy-protocol-whitelisted-ips: [ "127.0.0.1", "172.18.0.0/16" ]
remote:
  address: auto
`;
const files = {
  // server 1: Paper with Geyser (old config) — players join directly
  srv1: { '/': ['config/', 'plugins/', 'server.properties', 'spigot.yml'], '/config': ['paper-global.yml'], '/plugins': ['Geyser-Spigot/', 'Geyser-Spigot.jar'], '/config/paper-global.yml': PAPER_GLOBAL, '/spigot.yml': 'settings:\n  bungeecord: false\n', '/plugins/Geyser-Spigot/config.yml': GEYSER_OLD },
  // server 2: Velocity
  srv2: { '/': ['velocity.toml', 'forwarding.secret', 'plugins/'], '/plugins': [], '/velocity.toml': VELOCITY_TOML, '/forwarding.secret': 'S3cr3tF0rw4rd\n' },
  // server 3: Paper backend behind that Velocity (modern forwarding on)
  srv3: { '/': ['config/', 'spigot.yml', 'server.properties'], '/config': ['paper-global.yml'], '/config/paper-global.yml': BACKEND_GLOBAL, '/spigot.yml': 'settings:\n  bungeecord: false\n', '/server.properties': 'motd=Lobby\nonline-mode=true\nserver-port=25601\n' },
  srv5: { '/': ['config/', 'server.properties'], '/config': ['paper-global.yml'], '/config/paper-global.yml': PAPER_GLOBAL, '/server.properties': 'online-mode=true\n' },
  srv7: { '/': ['config/', 'server.properties'], '/config': ['paper-global.yml'], '/config/paper-global.yml': BACKEND_GLOBAL, '/server.properties': 'online-mode=false\n' },
  // server 6: a Discord bot
  srv6: { '/': ['index.js', 'package.json', 'node_modules/'] },
};
const writes = [];
const power = [];
const servers = [
  { id: 1, identifier: 'srv1', name: 'Survival', node: 1, allocations: [{ id: 101, ip: '0.0.0.0', port: 25581 }] },
  { id: 2, identifier: 'srv2', name: 'Network Proxy', node: 1, user: 2, allocations: [{ id: 102, ip: '0.0.0.0', port: 25600 }] },
  { id: 3, identifier: 'srv3', name: 'Lobby backend', node: 1, user: 2, allocations: [{ id: 103, ip: '0.0.0.0', port: 25601 }] },
  { id: 4, identifier: 'srv4', name: 'Odd port', node: 1, allocations: [{ id: 104, ip: '0.0.0.0', port: 45000 }] },
  { id: 5, identifier: 'srv5', name: 'Advika SMP', node: 2, allocations: [{ id: 201, ip: '103.1.1.1', port: 26000 }, { id: 202, ip: '103.1.1.1', port: 26001 }] },
  { id: 6, identifier: 'srv6', name: 'Ticket Bot', node: 1, allocations: [{ id: 105, ip: '0.0.0.0', port: 25569 }] },
  { id: 7, identifier: 'srv7', name: 'yogesh bhai', node: 1, user: 3, allocations: [{ id: 106, ip: '0.0.0.0', port: 25609, alias: '2.27.157.201' }] },
];
const APP = 'ptla_' + 'a'.repeat(43);
const CLIENT = 'ptlc_' + 'c'.repeat(43);
const list = (items, per = 100, page = 1) => ({
  object: 'list',
  data: items.slice((page - 1) * per, page * per).map((a) => ({ attributes: a })),
  meta: { pagination: { total: items.length, count: items.length, per_page: per, current_page: page, total_pages: Math.max(1, Math.ceil(items.length / per)) } },
});
const srvAttr = (s) => ({ ...s, uuid: `uuid-${s.id}`, user: s.user || 1, suspended: false, allocation: s.allocations[0].id, relationships: { allocations: { data: s.allocations.map((a) => ({ attributes: { ...a, alias: a.alias || null } })) } } });

const fake = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const auth = req.headers.authorization || '';
  const json = (code, o) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(o));
  };
  let body = '';
  req.on('data', (d) => (body += d));
  req.on('end', () => {
    const page = Number(u.searchParams.get('page')) || 1;
    const per = Number(u.searchParams.get('per_page')) || 50;
    if (u.pathname.startsWith('/api/application/')) {
      if (auth !== `Bearer ${APP}`) return json(401, { errors: [{ code: 'AuthenticationException' }] });
      if (u.pathname === '/api/application/nodes') return json(200, list([{ id: 1, uuid: 'n1', name: 'Google Node', fqdn: 'mt1.dreamnodes.cloud' }, { id: 2, uuid: 'n2', name: 'Advika', fqdn: 'adv.dreamnodes.cloud' }], per, page));
      if (u.pathname === '/api/application/servers') return json(200, list(servers.map(srvAttr), per, page));
      if (u.pathname === '/api/application/users') return json(200, list([{ id: 1, username: 'aditya', email: 'a@dreamnodes.cloud', root_admin: true }, { id: 2, username: 'yogesh', email: 'y@example.com', first_name: 'Yogesh', last_name: 'Bhai' }, { id: 3, username: 'ankur', email: 'ankur@example.com' }], per, page));
      return json(404, { errors: [{ code: 'NotFound' }] });
    }
    if (u.pathname.startsWith('/api/client')) {
      if (auth !== `Bearer ${CLIENT}`) return json(401, { errors: [{ code: 'AuthenticationException' }] });
      if (u.pathname === '/api/client/account') return json(200, { attributes: { username: 'aditya', admin: true } });
      const m = u.pathname.match(/^\/api\/client\/servers\/(\w+)\/(.+)$/);
      if (!m) return json(404, {});
      const fsx = files[m[1]] || { '/': [] };
      if (m[2] === 'files/list') {
        const dir = u.searchParams.get('directory');
        return json(200, { data: (fsx[dir] || []).map((name) => ({ attributes: { name: name.replace(/\/$/, ''), is_file: !name.endsWith('/') } })) });
      }
      if (m[2] === 'files/contents') {
        const f = u.searchParams.get('file');
        if (fsx[f] == null) return json(404, {});
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end(fsx[f]);
      }
      if (m[2] === 'files/write') {
        fsx[u.searchParams.get('file')] = body;
        writes.push(`${m[1]}${u.searchParams.get('file')}`);
        res.writeHead(204);
        return res.end();
      }
      if (m[2] === 'resources') return json(200, { attributes: { current_state: 'running' } });
      if (m[2] === 'power') {
        power.push(`${m[1]}:${JSON.parse(body).signal}`);
        res.writeHead(204);
        return res.end();
      }
    }
    json(404, {});
  });
});

(async () => {
  // ================= config editors (pure) =================
  ok('yaml: reads proxies.proxy-protocol', cfg.yamlBool(PAPER_GLOBAL, ['proxies', 'proxy-protocol']) === false);
  ok('yaml: does not confuse proxies.velocity.online-mode with bungee-cord.online-mode', cfg.yamlBool(BACKEND_GLOBAL, ['proxies', 'velocity', 'enabled']) === true);
  const set = cfg.yamlSet(PAPER_GLOBAL, ['proxies', 'proxy-protocol'], 'true');
  ok('yaml: sets only that value, file otherwise identical', set === PAPER_GLOBAL.replace('  proxy-protocol: false', '  proxy-protocol: true'));
  ok('yaml: missing key → null (never inserts blindly)', cfg.yamlSet('a: 1\n', ['proxies', 'proxy-protocol'], 'true') === null);
  ok('toml: velocity haproxy-protocol read/set', cfg.tomlBool(VELOCITY_TOML, 'haproxy-protocol') === false && cfg.tomlBool(cfg.tomlSetBool(VELOCITY_TOML, 'haproxy-protocol', true), 'haproxy-protocol') === true);
  const gOn = cfg.geyserSet(GEYSER_OLD, true, ['2.27.157.201']);
  const gr = cfg.geyserRead(gOn);
  ok('geyser (old config): enables PROXY and uncomments the whitelist with the shield IP', gr.format === 'old' && gr.enabled === true && gr.whitelist.join() === '2.27.157.201');
  ok('geyser (old config): comments kept', /# Whether to enable PROXY protocol/.test(gOn));
  const GEYSER_NEW = 'advanced:\n  bedrock:\n    use-haproxy-protocol: false\n    haproxy-protocol-whitelisted-ips:\n      - 127.0.0.1\n';
  const gNew = cfg.geyserRead(cfg.geyserSet(GEYSER_NEW, true, ['2.27.157.201']));
  ok('geyser (new config): switches on and replaces the block list', gNew.format === 'new' && gNew.enabled && gNew.whitelist.join() === '2.27.157.201');
  ok('geyser: unknown config is never edited', cfg.geyserSet('foo: bar\n', true, ['1.2.3.4']) === null);
  ok('role: Paper with velocity forwarding is a backend', cfg.guessRole('paper', { main: BACKEND_GLOBAL }) === 'backend-local');
  ok('role: velocity.toml → velocity', cfg.guessRole('velocity', {}) === 'velocity');
  ok('backend behind local Velocity never expects a PROXY header', cfg.expectedJava('backend-local', true) === false);

  // ================= pure planning =================
  const node = { pteroId: 1, name: 'Google Node', protected: true, gatewayId: 'gwA', address: '34.131.69.55', range: '25500-40000', javaRealIp: true, udp: true, bedrockRealIp: false };
  const r = shield.nodeRoute(node);
  ok('node route: range, same port, any TCP, UDP, Java real IP', r.port === '25500-40000' && r.backend === '34.131.69.55' && r.mode === 'any' && r.udp && r.proxyProtocol && !r.udpProxyProtocol);
  ok('node route passes DreamGate validation', !Object.keys(validateRoute(r).errors).length);
  ok('server inside the range needs no extra route', shield.serverRoutes(servers[0], node, null).routes.length === 0);
  ok('server outside the range gets an exact-port route', shield.serverRoutes(servers[3], node, null).routes.map((x) => x.port).join() === '45000');
  const ovr = shield.serverRoutes(servers[2], node, { mode: 'inherit', javaRealIp: false });
  ok('per-server override (real IP off) → exact-port route with real IP off', ovr.routes.length === 1 && ovr.routes[0].port === 25601 && ovr.routes[0].proxyProtocol === false && ovr.gatewayId === 'gwA');
  ok('unprotected node + inherit → nothing', shield.effective(servers[4], null, null) === null);
  const fwNeeds = shield.firewallNeeds(1, node, servers, { 4: { mode: 'own', gatewayId: 'gwB' } });
  ok('firewall: node range + own-mode server port outside it, both gateways allowed', fwNeeds.ports.join() === '25500:40000,45000' && fwNeeds.gatewayIds.sort().join() === 'gwA,gwB');
  ok('node validation rejects Wings ports and low ports', shield.validateNode({ address: '1.2.3.4', gatewayId: 'gwA', range: '2000-9000' }, { gwA: {} }).fields.range && shield.validateNode({ address: '1.2.3.4', gatewayId: 'gwA', range: '80-90' }, { gwA: {} }).fields.range);

  // firewall script: valid bash, and it actually builds the right rules (dry-run with fake iptables)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dnfw-'));
  const script = shield.firewallScript({ ports: ['25500:40000', '45000'], allow4: ['2.27.157.201'] });
  fs.writeFileSync(path.join(dir, 'fw.sh'), script, { mode: 0o700 });
  execFileSync('bash', ['-n', path.join(dir, 'fw.sh')]);
  ok('firewall script is valid bash', true);
  const fakeIpt = `#!/bin/bash\necho "$0 $*" >> ${dir}/calls\nif [ "$2" = "-S" ]; then exit 0; fi\nexit 0\n`;
  for (const b of ['iptables', 'ip6tables']) fs.writeFileSync(path.join(dir, b), fakeIpt, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, 'ip'), '#!/bin/bash\necho "2: eth0    inet 34.131.69.55/32 scope global eth0"\n', { mode: 0o755 });
  const out = execFileSync('bash', [path.join(dir, 'fw.sh')], { env: { ...process.env, PATH: `${dir}:${process.env.PATH}` } }).toString();
  const calls = fs.readFileSync(path.join(dir, 'calls'), 'utf8');
  ok('firewall: shield IP and the node itself are allowed', /DN-SHIELD -s 2\.27\.157\.201 -j RETURN/.test(calls) && /DN-SHIELD -s 34\.131\.69\.55 -j RETURN/.test(calls) && /DN-SHIELD -s 172\.16\.0\.0\/12 -j RETURN/.test(calls));
  ok('firewall: everything else dropped', /-A DN-SHIELD -j DROP/.test(calls));
  ok('firewall: hooks INPUT and Docker (DNAT) for TCP and UDP on each port spec', /-I DOCKER-USER -p udp -m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdstport 25500:40000 -j DN-SHIELD/.test(calls) && /-I INPUT -p tcp -m conntrack --ctdir ORIGINAL --ctorigdstport 45000 -j DN-SHIELD/.test(calls));
  ok('firewall: reports success', /DN_FW_OK/.test(out));
  const rm = execFileSync('bash', [path.join(dir, 'fw.sh'), 'remove'], { env: { ...process.env, PATH: `${dir}:${process.env.PATH}` } }).toString();
  ok('firewall: remove mode adds no rules', /DN_FW_REMOVED/.test(rm));
  fs.rmSync(dir, { recursive: true, force: true });

  // ================= end to end with the fake panel =================
  await new Promise((r2) => fake.listen(0, '127.0.0.1', r2));
  const url = `http://127.0.0.1:${fake.address().port}`;
  // two gateways registered in the panel
  await store.kvPut('dg_gateways', 'gwA', { id: 'gwA', name: 'mt1', host: '2.27.157.201', sshPort: 22 });
  await store.kvPut('dg_gateways', 'gwB', { id: 'gwB', name: 'mt2', host: '5.5.5.5', sshPort: 22 });
  const logs = [];
  const log = (l) => logs.push(l);

  let threw = null;
  try {
    await shield.saveConnection(store, { pteroUrl: url, appKey: 'ptla_' + 'x'.repeat(43) }, log);
  } catch (e) {
    threw = e;
  }
  ok('wrong Application key → clear error, nothing saved', threw && /rejected \(401\)/.test(threw.message) && !(await store.kvGet('sh_meta', 'settings')));
  const conn = await shield.saveConnection(store, { pteroUrl: url, appKey: APP, clientKey: CLIENT }, log);
  ok('connection saved; keys shown only as last 4 chars', conn.appKey === '…aaaa' && conn.clientKey === '…cccc' && logs.some((l) => /2 node\(s\), 7 server\(s\)/.test(l)));

  let ov = await shield.overview(store);
  ok('overview lists nodes, servers, gateways and owners', ov.nodes.length === 2 && ov.servers.length === 7 && ov.gateways.length === 2 && ov.owners.length === 3 && ov.owners.find((o) => o.id === 2).username === 'yogesh');
  ok('nothing on the gateways yet → every server off', ov.servers.every((s) => s.status === 'off'));
  ok('node address from public allocation IPs', ov.nodes.find((x) => x.id === 2).address === '103.1.1.1');

  // ---- a route made by hand on the DreamGate page, before Protection existed ----
  gwRoutes.gwA.push({ name: 'Hosting range', port: '25500-40000', backend: '34.131.69.55', proxyProtocol: true, mode: 'any', udp: true });
  ov = await shield.overview(store, { fresh: true });
  const n1 = ov.nodes.find((x) => x.id === 1);
  ok('live: node address guessed from the existing route', n1.address === '34.131.69.55' && n1.addressSource === 'routes');
  ok('live: the existing range route is offered for adoption', n1.detected && n1.detected.gatewayId === 'gwA' && String(n1.detected.route.port) === '25500-40000');
  ok('live: servers reached by that route show protected, with real IP on', ov.servers.find((x) => x.id === 2).status === 'protected' && ov.servers.find((x) => x.id === 2).live.javaRealIp === true && !ov.servers.find((x) => x.id === 2).managed);
  let pre = await shield.checkServer(store, 2);
  ok('live check: Velocity behind a real-IP route needs haproxy-protocol = true (not false)', pre.java.expected === true && pre.java.current === false && pre.protected);
  pre = await shield.checkServer(store, 6);
  ok('a Discord bot is not checked as Minecraft', pre.software === 'other' && pre.ok);
  pre = await shield.checkServer(store, 5);
  ok('server no gateway reaches: no PROXY header expected', pre.protected === false && pre.java.expected === false);
  // the "yogesh bhai" case: Paper behind a Velocity hosted elsewhere, proxy-protocol false
  pre = await shield.checkServer(store, 7);
  ok('Velocity backend whose owner has no Velocity here → behind a Velocity elsewhere', pre.role === 'backend-remote');
  ok('…and with the gateway sending PROXY, its false setting means it is NOT protected', !pre.ok && /NOT protected/.test(pre.problems.join(' ')));
  ok('…and it is not a one-click fix (it would cut the customer’s Velocity off)', pre.fixable === false && (await shield.fixServer(store, 7, {}, log)).changed.length === 0 && /proxy-protocol: false/.test(files.srv7['/config/paper-global.yml']));
  ov = await shield.overview(store);
  const y = ov.servers.find((x) => x.id === 7);
  ok('overview: route covers it but it is marked bypassed, with the reason', y.status === 'bypassed' && /some other way/.test(y.why));
  ok('overview: its shown address (the shield IP) counts as a gateway', y.join[0].gateway === true);
  pre = await shield.checkServer(store, 3);
  ok('Velocity backend whose owner HAS a Velocity here → backend on DreamNodes', pre.role === 'backend-local' && pre.ok);
  // a hand-made single-port override with real IP off wins over the range, like in DreamGate
  gwRoutes.gwA.push({ name: 'Lobby', port: 25601, backend: '34.131.69.55', proxyProtocol: false });
  await store.kvDelete('sh_cache', 'live'); // what a route change on the DreamGate page does
  pre = await shield.checkServer(store, 3);
  ok('live: exact-port route beats the range (real IP off for that port)', pre.want.javaRealIp === false && !pre.want.conflict);
  gwRoutes.gwA = gwRoutes.gwA.filter((x) => x.port !== 25601);
  await store.kvDelete('sh_cache', 'live');
  // a domain route with real IP off to the same server as the range (on) → conflict
  gwRoutes.gwA.push({ name: 'play.example.com', host: 'play.example.com', backend: '34.131.69.55:25600', proxyProtocol: false });
  await store.kvDelete('sh_cache', 'live');
  pre = await shield.checkServer(store, 2);
  ok('live: routes that disagree on real IP are reported', Boolean(pre.want.conflict) && /disagree/.test(pre.problems.join(' ')));
  gwRoutes.gwA = gwRoutes.gwA.filter((x) => !x.host);
  await store.kvDelete('sh_cache', 'live');
  await shield.adoptNode(store, 1, { gatewayId: 'gwA', port: '25500-40000' }, log);
  ov = await shield.overview(store, { fresh: true });
  ok('adopt: node now managed, in sync, nothing changed on the gateway', ov.nodes.find((x) => x.id === 1).profile.protected && !ov.nodes.find((x) => x.id === 1).needsApply && gwRoutes.gwA.length === 1);
  ok('adopt: servers now count as managed by Protection', ov.servers.find((x) => x.id === 2).managed);

  // ---- IP aliases follow protection: aegis when protected, adv1 when not ----
  const tinkered = [];
  shield.hooks.tinker = async (_s, php) => {
    tinkered.push(php);
    let changed = 0;
    for (const m of php.matchAll(/whereIn\("id", \[([\d,]+)\]\)->update\(\["ip_alias" => "([^"]+)"\]\)/g)) {
      const ids = m[1].split(',').map(Number);
      for (const x of servers) for (const a of x.allocations) if (ids.includes(a.id)) { a.alias = m[2]; changed++; }
    }
    return changed;
  };
  const alias = (id) => servers.find((x) => x.id === id).allocations.map((a) => a.alias).join();
  let st0 = await store.kvGet('sh_meta', 'settings');
  await store.kvPut('sh_meta', 'settings', { ...st0, panelSsh: { host: '9.9.9.9', port: 22, dir: '/var/www/pterodactyl' } });
  await shield.saveAliasSettings(store, { auto: true, gateways: { gwA: 'aegis.dreamnodes.cloud', gwB: 'aegis2.dreamnodes.cloud' }, nodes: { 1: 'adv1.dreamnodes.cloud', 2: 'adv2.dreamnodes.cloud' } }, log);
  ok('aliases: servers the gateway route reaches are shown as aegis', [1, 2, 3, 6, 7].every((id) => alias(id) === 'aegis.dreamnodes.cloud'));
  ok('aliases: a port no route reaches is shown as the node’s normal address', alias(4) === 'adv1.dreamnodes.cloud' && alias(5) === 'adv2.dreamnodes.cloud,adv2.dreamnodes.cloud');
  ok('aliases: unused allocations in the protected range follow too (new servers)', /where\("node_id", 1\)->whereNull\("server_id"\)->whereBetween\("port", \[25500, 40000\]\)->update\(\["ip_alias" => "aegis.dreamnodes.cloud"\]\)/.test(tinkered.at(-1)));
  ok('aliases: overview shows no drift after the sync', (await shield.overview(store, { fresh: true })).aliasDrift === 0);
  ok('aliases: bad names are refused', await shield.saveAliasSettings(store, { gateways: { gwA: 'not a host!' } }, log).then(() => false, (e) => /Check the highlighted/.test(e.message)));

  // protect node 1 through mt1
  await shield.protectNode(store, 1, { address: '34.131.69.55', range: '25500-40000', gatewayId: 'gwA', javaRealIp: true, udp: true, bedrockRealIp: false }, log);
  ok('protect node: one range route on mt1 (the adopted one, updated in place)', gwRoutes.gwA.length === 2 && routeOn('gwA', '25500-40000') && routeOn('gwA', '25500-40000').proxyProtocol === true);
  ok('protect node: the server outside the range got its own exact-port route', routeOn('gwA', 45000) && routeOn('gwA', 45000).backend === '34.131.69.55');
  ok('aliases switch automatically: the 45000 server is now shown as aegis', alias(4) === 'aegis.dreamnodes.cloud');
  ov = await shield.overview(store);
  const sv = (id) => ov.servers.find((s) => s.id === id);
  ok('servers on the node now show protected', [1, 2, 3, 4, 6].every((id) => sv(id).status === 'protected') && sv(5).status === 'off');
  ok('node shows in sync', !ov.nodes.find((x) => x.id === 1).needsApply);

  // per-server: the Velocity backend must not get a PROXY header → real IP off for it
  await shield.saveServer(store, 3, { mode: 'inherit', javaRealIp: false }, log);
  ok('per-server real IP off → exact-port route with real IP off beats the range', routeOn('gwA', 25601) && routeOn('gwA', 25601).proxyProtocol === false);

  // config check + fix through the Client API
  let rep = await shield.checkServer(store, 1);
  ok('check: Paper detected, mismatch found (route sends real IP, server false)', rep.software === 'paper' && rep.role === 'direct' && !rep.ok && rep.java.current === false && rep.java.expected === true);
  const fix = await shield.fixServer(store, 1, { restart: true }, log);
  ok('fix: proxy-protocol set to true, backup written, server restarted', fix.changed.some((c) => /proxy-protocol → true/.test(c)) && writes.includes('srv1/config/paper-global.yml.dn-backup') && power.includes('srv1:restart'));
  ok('fix: rest of paper-global.yml untouched', files.srv1['/config/paper-global.yml'] === PAPER_GLOBAL.replace('proxy-protocol: false', 'proxy-protocol: true'));
  rep = await shield.checkServer(store, 1);
  ok('check after fix: OK', rep.ok);
  rep = await shield.checkServer(store, 2);
  ok('check: Velocity detected, haproxy-protocol must be true', rep.software === 'velocity' && rep.java.expected === true && !rep.ok);
  await shield.fixServer(store, 2, {}, log);
  ok('fix: velocity.toml haproxy-protocol = true', /haproxy-protocol = true/.test(files.srv2['/velocity.toml']));
  rep = await shield.checkServer(store, 3);
  ok('check: backend behind Velocity guessed and OK with proxy-protocol false', rep.role === 'backend-local' && rep.ok);

  // Bedrock real IP for the Survival server only
  await shield.saveServer(store, 1, { mode: 'inherit', bedrockRealIp: true }, log);
  ok('Bedrock real IP for one server → its own UDP route with Bedrock PROXY', routeOn('gwA', 25581) && routeOn('gwA', 25581).udpProxyProtocol === true && routeOn('gwA', 25581).proxyProtocol === true);
  rep = await shield.checkServer(store, 1);
  ok('check: Geyser does not trust the shield yet', !rep.ok && rep.bedrock && rep.bedrock.expected === true);
  await shield.fixServer(store, 1, {}, log);
  ok('fix: Geyser whitelists the shield IP', cfg.geyserRead(files.srv1['/plugins/Geyser-Spigot/config.yml']).whitelist.join() === '2.27.157.201');

  // a server on an unprotected node, protected on its own through mt2
  await shield.saveServer(store, 5, { mode: 'own', gatewayId: 'gwB', address: '103.1.1.1' }, log);
  ok('protect a single server: one exact-port route per allocation on mt2', routeOn('gwB', 26000) && routeOn('gwB', 26001) && gwRoutes.gwB.length === 2);
  ok('aliases: that single server switched to its gateway’s name (aegis2)', alias(5) === 'aegis2.dreamnodes.cloud,aegis2.dreamnodes.cloud');

  // migrate node 1 from mt1 to mt2
  const beforeA = gwRoutes.gwA.length;
  await shield.protectNode(store, 1, { address: '34.131.69.55', range: '25500-40000', gatewayId: 'gwB', javaRealIp: true, udp: true }, log);
  ok('move node: range route now on mt2', routeOn('gwB', '25500-40000'));
  ok('move node: its server routes followed to mt2', routeOn('gwB', 45000) && routeOn('gwB', 25601) && routeOn('gwB', 25581));
  ok('move node: nothing of it left on mt1', beforeA > 0 && gwRoutes.gwA.length === 0);
  ok('move node: its servers are now shown as the new gateway’s name', [1, 2, 3, 4, 6, 7].every((id) => alias(id) === 'aegis2.dreamnodes.cloud'));
  ok('move: new route was created before the old one was removed', logs.findIndex((l) => /Removing the old route/.test(l)) > logs.findIndex((l) => /^Route on mt2/.test(l)));

  // drift: someone deletes a route by hand
  gwRoutes.gwB = gwRoutes.gwB.filter((x) => String(x.port) !== '45000');
  const v = await shield.verify(store, log);
  ok('verify: catches a route deleted by hand', v.problems.length === 1 && /45000 is missing on mt2/.test(v.problems[0]));
  await shield.syncServer(store, 4, log);
  ok('sync: re-creates the missing route', routeOn('gwB', 45000));
  ok('verify after sync: clean', (await shield.verify(store, log)).problems.length === 0);

  // ---- one-click Velocity network for owner yogesh ----
  const insp = await shield.inspectNetwork(store, 2, log);
  ok('network: finds the owner’s Velocity and Paper backend', insp.proxyId === 2 && insp.backendIds.join() === '3');
  const prev = await shield.networkSetup(store, 2, { proxyId: 2, backendIds: [3] }, log);
  ok('network preview: forwarding mode → modern on the proxy', prev.proxy.changes.some((c) => /forwarding-mode "NONE" → "modern"/.test(c)) && !prev.applied);
  ok('network preview: backend gets the secret and online-mode=false', prev.backends[0].changes.some((c) => /velocity.secret/.test(c)) && prev.backends[0].changes.some((c) => /online-mode → false/.test(c)) && !prev.backends[0].missingInProxy);
  ok('network preview changes nothing', /"NONE"/.test(files.srv2['/velocity.toml']));
  power.length = 0;
  const done = await shield.networkSetup(store, 2, { proxyId: 2, backendIds: [3], apply: true }, log);
  ok('network apply: velocity.toml modern + backend secret written', done.applied && /player-info-forwarding-mode = "modern"/.test(files.srv2['/velocity.toml']) && /secret: 'S3cr3tF0rw4rd'/.test(files.srv3['/config/paper-global.yml']));
  ok('network apply: server.properties online-mode=false, rest kept', files.srv3['/server.properties'] === 'motd=Lobby\nonline-mode=false\nserver-port=25601\n');
  ok('network apply: backend restarted before the proxy', power.join() === 'srv3:restart,srv2:restart');
  ok('network apply: roles remembered', (await store.kvGet('sh_servers', '3')).role === 'backend-local' && (await store.kvGet('sh_servers', '2')).role === 'velocity');
  const again = await shield.networkSetup(store, 2, { proxyId: 2, backendIds: [3] }, log);
  ok('network: running it again changes nothing', !again.proxy.changes.length && !again.backends[0].changes.length);

  // ---- Details: the chosen setup's guide as a checklist ----
  let det = await shield.serverDetails(store, 7, {});
  const st = (id) => det.steps.find((x) => x.id === id);
  ok('details: Paper with forwarding, owner has no Velocity → suggested “Velocity elsewhere, Paper here”', det.setup === 'network-remote' && det.suggested === 'network-remote');
  ok('details: route step ok, proxy-protocol step to do (false, route sends real IP)', st('7:route').status === 'ok' && st('7:pp').status === 'todo' && st('7:pp').now === 'false' && st('7:pp').need === 'true');
  ok('details: without the customer’s secret the secret step is manual', st('7:secret').status === 'manual');
  ok('details: switching proxy-protocol is “careful” and left out of Fix all', st('7:pp').careful && det.counts.fixable === 0);
  ok('details: exact line for the customer’s velocity.toml, pointing at the gateway’s name', st('7:customer').copy === 'yogesh-bhai = "aegis2.dreamnodes.cloud:25609"');
  det = await shield.serverDetails(store, 7, { secret: 'CustSecret1' });
  ok('details: with the secret pasted, the secret step can be fixed', st('7:secret').status === 'todo' && st('7:secret').edit);
  await shield.applySetup(store, 7, { setup: 'network-remote', secret: 'CustSecret1', stepIds: ['7:secret'] }, log);
  ok('apply one step: only the secret changed, proxy-protocol left alone', /secret: 'CustSecret1'/.test(files.srv7['/config/paper-global.yml']) && /proxy-protocol: false/.test(files.srv7['/config/paper-global.yml']));
  det = await shield.serverDetails(store, 7, {});
  ok('the choice and secret are remembered', det.savedSetup === 'network-remote' && det.hasSecret && st('7:secret').status === 'ok');
  // the user overrides the suggestion: it is really a plain server
  det = await shield.serverDetails(store, 7, { setup: 'direct' });
  ok('choosing “Plain Paper” instead shows the plain-Paper steps', det.setup === 'direct' && st('7:novel') && st('7:novel').status === 'todo');

  // network-local seen from the backend
  det = await shield.serverDetails(store, 3, { setup: 'network-local', proxyId: 2 });
  ok('details (backend): proxy and its steps are included', det.proxy.id === 2 && det.steps.some((x) => x.id === '2:haproxy') && det.steps.some((x) => x.id === '3:secret'));
  ok('details (backend): forwarding already set up by the network step → ok', st('3:secret').status === 'ok' && st('3:velon').status === 'ok' && st('3:props').status === 'ok' && st('3:pp').status === 'ok');
  ok('details (backend): listed in the proxy’s [servers]', st('3:listed').status === 'ok');
  // the proxy loses its [servers] entry → the panel can add it back
  files.srv2['/velocity.toml'] = files.srv2['/velocity.toml'].replace(/^lobby = .*\n/m, '');
  det = await shield.serverDetails(store, 2, { setup: 'network-local', backendIds: [3] });
  ok('details (proxy): missing [servers] entry offered with the node address', st('3:listed').status === 'todo' && st('3:listed').copy === 'lobby-backend = "34.131.69.55:25601"');
  await shield.applySetup(store, 2, { setup: 'network-local', backendIds: [3], stepIds: ['3:listed'] }, log);
  ok('apply: entry added under [servers], rest of velocity.toml intact', /\[servers\]\nlobby-backend = "34\.131\.69\.55:25601"/.test(files.srv2['/velocity.toml']) && /\[advanced\]/.test(files.srv2['/velocity.toml']));
  det = await shield.serverDetails(store, 6, {});
  ok('details: bot → “Not Minecraft”, nothing to do', det.setup === 'other' && det.counts.todo === 0);
  det = await shield.serverDetails(store, 1, {});
  ok('details: plain Paper server that was fixed earlier is all ok', det.setup === 'direct' && st('1:pp').status === 'ok');

  // unprotect node 1
  await shield.unprotectNode(store, 1, log);
  ok('unprotect node: its range and server routes are gone, the own-protected server stays', !routeOn('gwB', '25500-40000') && !routeOn('gwB', 45000) && routeOn('gwB', 26000));
  ov = await shield.overview(store);
  ok('after unprotect: node 1 servers off', [1, 2, 3, 4, 6].every((id) => ov.servers.find((s) => s.id === id).status === 'off'));
  ok('after unprotect: aliases back to adv1, the separately protected server keeps aegis2', [1, 2, 3, 4, 6, 7].every((id) => alias(id) === 'adv1.dreamnodes.cloud') && alias(5) === 'aegis2.dreamnodes.cloud,aegis2.dreamnodes.cloud');
  // without the alias, customers would be shown the node's own IP: that is a bypass
  servers.find((x) => x.id === 5).allocations.forEach((a) => (a.alias = null));
  ov = await shield.overview(store, { fresh: true });
  const adv = ov.servers.find((s) => s.id === 5);
  ok('server shown to customers with the node’s own IP is bypassed, not protected', adv.status === 'bypassed' && /103\.1\.1\.1/.test(adv.why) && ov.aliasDrift === 2);
  ok('activity log records each action', ov.log.length >= 8);

  // ================= auto-protect =================
  const auto = require('../lib/auto');
  servers.find((x) => x.id === 5).allocations.forEach((a) => (a.alias = 'aegis2.dreamnodes.cloud'));
  // the range route made by hand on the DreamGate page again, node 1 not managed
  gwRoutes.gwA.push({ name: 'Hosting range', port: '25500-40000', backend: '34.131.69.55', proxyProtocol: true, mode: 'any', udp: true });
  await store.kvDelete('sh_cache', 'live');
  let st1 = await store.kvGet('sh_meta', 'settings');
  await store.kvPut('sh_meta', 'settings', { ...st1, auto: { enabled: true, gatewayId: 'gwA', tokenHash: require('crypto').createHash('sha256').update('tick-token').digest('hex') } });
  const gwBefore = JSON.stringify(gwRoutes);
  const dry = await auto.run(store, () => {}, { dryRun: true });
  ok('auto preview: adopts the hand-made range and protects the odd-port server', dry.actions.some((x) => x.kind === 'adopt' && x.target === 'Google Node') && dry.actions.some((x) => x.kind === 'protect' && x.target === 'Odd port'));
  ok('auto preview changes nothing on the gateways', JSON.stringify(gwRoutes) === gwBefore && !(await store.kvGet('sh_nodes', '1')).protected);
  power.length = 0;
  let ar = await auto.run(store, () => {});
  ok('auto: node adopted, nothing changed on its range route', (await store.kvGet('sh_nodes', '1')).protected && routeOn('gwA', '25500-40000').proxyProtocol === true);
  ok('auto: server outside the range got its own route on the auto gateway', routeOn('gwA', 45000) && routeOn('gwA', 45000).backend === '34.131.69.55');
  ok('auto: every server on the node is shown as aegis', [1, 2, 3, 4, 6, 7].every((id) => alias(id) === 'aegis.dreamnodes.cloud'));
  ok('auto: the run is recorded', (await store.kvGet('sh_meta', 'settings')).auto.lastRun.ok && !(await store.kvGet('sh_meta', 'settings')).auto.runningSince);

  // a customer creates a new Paper server and starts it once (proxy-protocol still false)
  files.srv8 = { '/': ['config/', 'server.properties'], '/config': ['paper-global.yml'], '/config/paper-global.yml': PAPER_GLOBAL, '/server.properties': 'online-mode=true\n' };
  servers.push({ id: 8, identifier: 'srv8', name: 'New SMP', node: 1, user: 3, allocations: [{ id: 108, ip: '0.0.0.0', port: 25700 }] });
  // and a vanilla server (can't read PROXY protocol)
  files.srv9 = { '/': ['server.properties', 'server.jar'], '/server.properties': 'online-mode=true\n' };
  servers.push({ id: 9, identifier: 'srv9', name: 'Vanilla', node: 1, user: 3, allocations: [{ id: 109, ip: '0.0.0.0', port: 25710 }] });
  // and a server on node 2 whose port another node already uses on the auto gateway
  servers.push({ id: 10, identifier: 'srv10', name: 'Clash', node: 2, user: 3, allocations: [{ id: 203, ip: '103.1.1.1', port: 45000 }] });
  power.length = 0;
  ar = await auto.run(store, () => {});
  ar = await auto.run(store, () => {}, { force: true }); // checks are capped per run
  ok('auto: new Paper server shown as aegis', alias(8) === 'aegis.dreamnodes.cloud');
  ok('auto: its proxy-protocol switched on and it was restarted', /proxy-protocol: true/.test(files.srv8['/config/paper-global.yml']) && power.includes('srv8:restart'));
  ok('auto: vanilla server gets an exact route with real IP off (players can join)', routeOn('gwA', 25710) && routeOn('gwA', 25710).proxyProtocol === false);
  ok('auto: a port clash is reported, not forced', !gwRoutes.gwA.some((r) => r.port === 45000 && r.backend === '103.1.1.1') && routeOn('gwA', 45000).backend === '34.131.69.55' && ar.actions.concat((await store.kvGet('sh_meta', 'settings')).auto.lastRun.actions).some((x) => x.kind === 'warn' && x.target === 'Clash'));
  ok('auto: a backend behind a customer’s own Velocity is left for a human', !/proxy-protocol: true/.test(files.srv7['/config/paper-global.yml']));
  power.length = 0;
  const routesNow = JSON.stringify(gwRoutes);
  ar = await auto.run(store, () => {}, { force: true });
  ok('auto: running again changes nothing and restarts nothing', JSON.stringify(gwRoutes) === routesNow && power.length === 0 && !ar.actions.some((x) => x.done && x.kind !== 'warn'));

  // the gateway's timer
  ok('tick: wrong token refused', (await auto.tick(store, 'nope')).status === 401);
  const tk = await auto.tick(store, 'tick-token');
  ok('tick: right token runs', tk.status === 200 && tk.body.ok);
  st1 = await store.kvGet('sh_meta', 'settings');
  await store.kvPut('sh_meta', 'settings', { ...st1, auto: { ...st1.auto, enabled: false } });
  ok('tick: does nothing while auto-protect is off', (await auto.tick(store, 'tick-token')).body.skipped === 'off');
  ok('timer script calls the panel with the token', /Authorization: Bearer abc/.test(auto.timerScript('https://cp.example.com/api/auto/tick', 'abc')));

  fake.close();
  console.log(`\nAll ${n} protection checks passed.`);
})().catch((e) => {
  console.error('\nTEST FAILED:', e.stack || e.message);
  fake.close();
  process.exit(1);
});
