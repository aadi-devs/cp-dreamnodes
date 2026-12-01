'use strict';
// End-to-end test: fake backends + real gateway + simulated Minecraft clients.
// No external deps. Exits non-zero on any failure.

const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { RouteTable } = require('../lib/routes');
const { Gateway } = require('../lib/gateway');
const { createAdminServer } = require('../lib/admin');
const mc = require('../lib/mcproto');

const PROXY_SIG = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function fakeBackend(label) {
  const conns = [];
  const server = net.createServer((sock) => {
    const rec = { data: Buffer.alloc(0), proxyHeader: null };
    conns.push(rec);
    sock.on('data', (c) => {
      rec.data = Buffer.concat([rec.data, c]);
      if (!rec.proxyHeader && rec.data.length >= 16 && rec.data.subarray(0, 12).equals(PROXY_SIG)) {
        rec.proxyHeader = rec.data.subarray(0, 16 + rec.data.readUInt16BE(14));
      }
      sock.write(Buffer.from(`ACK:${label}`)); // so the client knows it reached a backend
    });
    sock.on('error', () => {});
  });
  return { server, conns, port: () => server.address().port };
}

function handshake(host, nextState) {
  const vi = mc.writeVarInt;
  const addr = Buffer.from(host, 'utf8');
  const body = Buffer.concat([vi(0x00), vi(765), vi(addr.length), addr, Buffer.from([0x63, 0xdd]), vi(nextState)]);
  return Buffer.concat([vi(body.length), body]);
}
function loginStart(name) {
  const vi = mc.writeVarInt;
  const n = Buffer.from(name, 'utf8');
  const body = Buffer.concat([vi(0x00), vi(n.length), n]);
  return Buffer.concat([vi(body.length), body]);
}

/** Connect to the gateway, send handshake(+login), resolve with {reply, closed}. */
function client(port, host, { nextState = 2, name = 'Tester', split = false } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1');
    let reply = Buffer.alloc(0);
    sock.on('connect', async () => {
      const hs = handshake(host, nextState);
      if (split && hs.length > 6) {
        sock.write(hs.subarray(0, 4));
        await wait(30);
        sock.write(hs.subarray(4));
      } else {
        sock.write(hs);
      }
      if (nextState === 2) sock.write(loginStart(name));
    });
    sock.on('data', (c) => {
      reply = Buffer.concat([reply, c]);
    });
    sock.on('close', () => resolve({ reply }));
    sock.on('error', (e) => reject(e));
    setTimeout(() => {
      sock.destroy();
      resolve({ reply });
    }, 1500);
  });
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dreamgate-'));
  const routesFile = path.join(dir, 'routes.json');

  const A = fakeBackend('survival');
  const B = fakeBackend('skyblock');
  await new Promise((r) => A.server.listen(0, '127.0.0.1', r));
  await new Promise((r) => B.server.listen(0, '127.0.0.1', r));

  fs.writeFileSync(
    routesFile,
    JSON.stringify({
      routes: [
        { name: 'Survival', host: 'survival.dreamnodes.cloud', backend: `127.0.0.1:${A.port()}`, proxyProtocol: true },
        { name: 'Skyblock', host: 'skyblock.dreamnodes.cloud', backend: `127.0.0.1:${B.port()}`, proxyProtocol: false },
        { name: 'Wild', host: '*.mc.dreamnodes.cloud', backend: `127.0.0.1:${B.port()}`, proxyProtocol: false },
      ],
    })
  );

  const routes = new RouteTable(routesFile);
  const gateway = new Gateway(routes, { log: () => {} });
  await new Promise((r) => gateway.listen(0, '127.0.0.1', r));
  const gport = gateway.server.address().port;

  const adminToken = 'test-token-abcdef1234567890';
  const admin = createAdminServer(routes, gateway, { token: adminToken });
  await new Promise((r) => admin.listen(0, '127.0.0.1', r));
  const aport = admin.address().port;

  let passed = 0;
  const check = (name, cond) => {
    assert.ok(cond, name);
    console.log(`  ok  ${name}`);
    passed += 1;
  };

  // 1. survival -> backend A, with PROXY header carrying the client IP
  await client(gport, 'survival.dreamnodes.cloud');
  await wait(100);
  check('survival routed to backend A', A.conns.length === 1);
  check('backend A got PROXY protocol header', A.conns[0] && A.conns[0].proxyHeader);
  check('PROXY header is v2 PROXY/TCPv4', A.conns[0].proxyHeader && A.conns[0].proxyHeader[12] === 0x21 && A.conns[0].proxyHeader[13] === 0x11);
  check('backend A got source IP 127.0.0.1', A.conns[0].proxyHeader && A.conns[0].proxyHeader.subarray(16, 20).join('.') === '127.0.0.1');
  check('handshake bytes forwarded after header', A.conns[0].data.length > A.conns[0].proxyHeader.length);

  // 2. skyblock -> backend B, NO proxy header
  await client(gport, 'skyblock.dreamnodes.cloud');
  await wait(100);
  check('skyblock routed to backend B', B.conns.length === 1);
  check('backend B got NO proxy header', B.conns[0] && !B.conns[0].proxyHeader);
  check('backend B received the handshake', B.conns[0] && B.conns[0].data.length > 0);

  // 3. wildcard route
  await client(gport, 'anything.mc.dreamnodes.cloud');
  await wait(100);
  check('wildcard routed to backend B', B.conns.length === 2);

  // 4. uppercase + trailing dot still routes
  await client(gport, 'SURVIVAL.DreamNodes.Cloud.');
  await wait(100);
  check('case/dot-normalised host routed to A', A.conns.length === 2);

  // 5. unknown host (login) -> kick packet
  const r5 = await client(gport, 'nope.dreamnodes.cloud', { nextState: 2 });
  const parsedKick = (() => {
    try {
      const len = mc.readVarInt(r5.reply, 0);
      return r5.reply.length > 0 && r5.reply[len.size] === 0x00;
    } catch {
      return false;
    }
  })();
  check('unknown host gets a kick packet', r5.reply.length > 0 && parsedKick);

  // 6. split handshake (arrives in two TCP chunks) still routes
  const before = A.conns.length;
  await client(gport, 'survival.dreamnodes.cloud', { split: true });
  await wait(120);
  check('split handshake routed correctly', A.conns.length === before + 1);

  // 6b. real-network timing: backend dial is slow and Login Start arrives as a
  //     separate packet while we're still dialing. It must not be lost.
  {
    const realConnect = net.connect;
    net.connect = function (opts) {
      const s = new net.Socket();
      setTimeout(() => s.connect(opts), 150); // simulate ~150ms to a remote backend
      return s;
    };
    const before6b = A.conns.length;
    await new Promise((resolve, reject) => {
      const sock = realConnect(gport, '127.0.0.1');
      sock.on('connect', async () => {
        sock.write(handshake('survival.dreamnodes.cloud', 2));
        await wait(40); // Login Start sent separately, mid-dial
        sock.write(loginStart('LateLogin'));
      });
      sock.on('error', reject);
      setTimeout(() => { sock.destroy(); resolve(); }, 600);
    });
    net.connect = realConnect;
    await wait(50);
    const rec = A.conns[before6b];
    check('slow backend dial: connection reached backend', A.conns.length === before6b + 1);
    check('slow backend dial: Login Start not lost', rec && rec.data.includes(Buffer.from('LateLogin')));
  }

  // 7. admin API: add a route, then it works immediately (hot reload)
  const C = fakeBackend('creative');
  await new Promise((r) => C.server.listen(0, '127.0.0.1', r));
  const addRes = await fetch(`http://127.0.0.1:${aport}/api/routes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ name: 'Creative', host: 'creative.dreamnodes.cloud', backend: `127.0.0.1:${C.port()}`, proxyProtocol: true }),
  }).then((r) => r.json());
  check('admin API accepted new route', addRes.ok === true);
  await wait(150); // allow file-watch reload (load() is also called synchronously)
  await client(gport, 'creative.dreamnodes.cloud');
  await wait(100);
  check('newly added route works without restart', C.conns.length === 1);

  // 8. admin API rejects bad input and bad token
  const bad = await fetch(`http://127.0.0.1:${aport}/api/routes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
    body: JSON.stringify({ host: 'not a host', backend: 'nope' }),
  });
  check('admin API rejects invalid route (400)', bad.status === 400);
  const noauth = await fetch(`http://127.0.0.1:${aport}/api/routes`, { headers: { Authorization: 'Bearer wrong' } });
  check('admin API rejects wrong token (401)', noauth.status === 401);

  // 9. status endpoint reflects routing
  const status = await fetch(`http://127.0.0.1:${aport}/api/status`, { headers: { Authorization: `Bearer ${adminToken}` } }).then((r) => r.json());
  check('status endpoint reports routed > 0', status.ok && status.stats.routed >= 5);

  // 10. PORT routing: same IP, different port -> different server
  const freePort = () =>
    new Promise((r) => {
      const s = net.createServer().listen(0, '127.0.0.1', () => {
        const p = s.address().port;
        s.close(() => r(p));
      });
    });
  const api = (method, p, body) =>
    fetch(`http://127.0.0.1:${aport}${p}`, {
      method,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${adminToken}` },
      body: body ? JSON.stringify(body) : undefined,
    }).then(async (r) => ({ status: r.status, body: await r.json() }));
  // wire live port sync the same way index.js does
  const syncPorts = () => gateway.syncPorts(routes.listenPorts(), { reserved: [aport] });
  routes.on('reload', syncPorts);

  const P1 = await freePort();
  const P2 = await freePort();
  const P3 = await freePort();
  const D = fakeBackend('special');
  await new Promise((r) => D.server.listen(0, '127.0.0.1', r));
  const count = () => ({ A: A.conns.length, B: B.conns.length, C: C.conns.length, D: D.conns.length });

  check('API: port-only route accepted', (await api('POST', '/api/routes', { name: 'PortB', port: P1, backend: `127.0.0.1:${B.port()}` })).body.ok);
  check('API: second port route accepted', (await api('POST', '/api/routes', { name: 'PortA', port: P2, backend: `127.0.0.1:${A.port()}`, proxyProtocol: true })).body.ok);
  check(
    'API: port+domain route accepted',
    (await api('POST', '/api/routes', { name: 'PortSpecial', port: P1, host: 'special.dreamnodes.cloud', backend: `127.0.0.1:${D.port()}` })).body.ok
  );
  await wait(150);
  const st = (await api('GET', '/api/status')).body;
  check('gateway opened the new ports by itself', [P1, P2].every((p) => st.ports.some((x) => x.port === p && x.state === 'listening')));

  let c0 = count();
  await client(P1, 'whatever.example.com');
  await wait(100);
  check('join on port P1 (any domain) -> backend B', count().B === c0.B + 1);

  c0 = count();
  await client(P2, 'whatever.example.com');
  await wait(100);
  check('same IP, different port P2 -> backend A', count().A === c0.A + 1);
  check('port route sends PROXY header when enabled', A.conns[A.conns.length - 1].proxyHeader);
  const ph = A.conns[A.conns.length - 1].proxyHeader;
  check('PROXY header dst port is the front port P2', ph && ph.readUInt16BE(26) === P2);

  c0 = count();
  await client(P1, 'special.dreamnodes.cloud');
  await wait(100);
  check('port + domain beats port-only on the same port -> backend D', count().D === c0.D + 1 && count().B === c0.B);

  c0 = count();
  await client(P2, 'skyblock.dreamnodes.cloud'); // skyblock domain route -> B, but port route P2 -> A wins
  await wait(100);
  check('port route beats a domain-only route', count().A === c0.A + 1 && count().B === c0.B);

  c0 = count();
  await client(gport, 'skyblock.dreamnodes.cloud');
  await wait(100);
  check('domain routing on the main port still works', count().B === c0.B + 1);

  c0 = count();
  const r10 = await client(gport, 'whatever.example.com');
  check('main port with unknown domain still kicks (port routes do not leak)', r10.reply.length > 0 && count().B === c0.B && count().A === c0.A);

  // IP matching: route bound to the front IP the player connected to
  check('API: ip+port route accepted', (await api('POST', '/api/routes', { name: 'IpMatch', ip: '127.0.0.1', port: P3, backend: `127.0.0.1:${C.port()}` })).body.ok);
  check('API: route for another IP on same port accepted', (await api('POST', '/api/routes', { name: 'IpOther', ip: '10.255.255.1', port: P3, backend: `127.0.0.1:${B.port()}` })).body.ok);
  await wait(150);
  c0 = count();
  await client(P3, 'x.example.com');
  await wait(100);
  check('ip+port route picks the IP the player connected to', count().C === c0.C + 1 && count().B === c0.B);

  // validation
  check('API rejects a route with no domain, port or IP', (await api('POST', '/api/routes', { backend: '1.2.3.4:25565' })).status === 400);
  check('API rejects the admin port as a player port', (await api('POST', '/api/routes', { port: aport, backend: '1.2.3.4:25565' })).status === 400);
  check('API rejects a bad port', (await api('POST', '/api/routes', { port: 70000, backend: '1.2.3.4:25565' })).status === 400);

  // port already taken by another program -> reported, other ports unaffected
  const squatter = net.createServer().listen(0, '127.0.0.1');
  await new Promise((r) => squatter.once('listening', r));
  const taken = squatter.address().port;
  await api('POST', '/api/routes', { name: 'Taken', port: taken, backend: `127.0.0.1:${B.port()}` });
  await wait(150);
  const st2 = (await api('GET', '/api/status')).body;
  const tk = st2.ports.find((x) => x.port === taken);
  check('busy port is reported as an error, not a crash', tk && tk.state === 'error' && /in use/.test(tk.error));
  c0 = count();
  await client(P1, 'whatever.example.com');
  await wait(100);
  check('other ports keep working while one port is busy', count().B === c0.B + 1);
  squatter.close();

  // delete by match -> port closes
  const del = await api('DELETE', `/api/routes?port=${P2}`);
  check('API deletes a route by port', del.status === 200 && del.body.removed === 1);
  await wait(150);
  const refused = await new Promise((r) => {
    const s = net.connect(P2, '127.0.0.1');
    s.on('connect', () => { s.destroy(); r(false); });
    s.on('error', () => r(true));
  });
  check('port closes when no route uses it any more', refused);
  check('deleting a missing route returns 404', (await api('DELETE', `/api/routes?port=${P2}`)).status === 404);

  const listed = (await api('GET', '/api/routes')).body.routes;
  check('route list shows port and match', listed.some((r) => r.port === P1 && r.match === `*:${P1}`));
  D.server.close();

  console.log(`\nAll ${passed} checks passed.`);
  gateway.close();
  admin.close();
  A.server.close();
  B.server.close();
  C.server.close();
  fs.rmSync(dir, { recursive: true, force: true });
  process.exit(0);
})().catch((e) => {
  console.error('\nTEST FAILED:', e.message);
  process.exit(1);
});
