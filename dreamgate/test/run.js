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
  check("gateway opened the new ports by itself", [P1, P2].every((p) => st.ports.some((x) => x.port <= p && x.to >= p && x.state === "listening")));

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

  // 11. PORT RANGE, SAME PORT, ANY-TCP — the hosting setup: every port -> same port on a node
  //     Backends listen on 127.0.0.2 (another "machine") on the same port numbers the gateway uses.
  const freeRun = async (n) => {
    for (let tries = 0; tries < 50; tries++) {
      const base = 41000 + Math.floor(Math.random() * 8000);
      const ok = await Promise.all(
        Array.from({ length: n }, (_, i) =>
          new Promise((r) => {
            const s = net.createServer();
            s.once('error', () => r(false));
            s.listen(base + i, '127.0.0.1', () => s.close(() => r(true)));
          })
        )
      );
      if (ok.every(Boolean)) return base;
    }
    throw new Error('no free port run');
  };
  const R = await freeRun(4); // R..R+3
  const nodeSrv = []; // fake "customer servers" on the node, same port numbers
  for (let i = 0; i < 4; i++) {
    const rec = { conns: [] };
    rec.server = net.createServer((sock) => {
      const c = { data: Buffer.alloc(0) };
      rec.conns.push(c);
      if (i === 2) sock.write('VOTIFIER 2.0 hello\n'); // server-speaks-first service on R+2
      sock.on('data', (d) => {
        c.data = Buffer.concat([c.data, d]);
        sock.write(`ACK:${R + i}`);
      });
      sock.on('error', () => {});
    });
    await new Promise((r) => rec.server.listen(R + i, '127.0.0.2', r));
    nodeSrv.push(rec);
  }
  const got = (i) => nodeSrv[i].conns.length;

  const rr = await api('POST', '/api/routes', { name: 'Node1', port: `${R}-${R + 3}`, backend: '127.0.0.2', proxyProtocol: true, mode: 'any' });
  check('API: port range with same-port backend accepted', rr.status === 200 && rr.body.route.port === `${R}-${R + 3}` && rr.body.route.backend === '127.0.0.2');
  await wait(200);
  const st11 = (await api('GET', '/api/status')).body;
  check('status compacts the range into one entry', st11.ports.some((x) => x.port === R && x.to === R + 3 && x.count === 4));
  check('status totals count every port', st11.portTotals && st11.portTotals.listening >= 4);

  await client(R + 1, 'customer.example.com');
  await wait(100);
  check('join on R+1 -> same port R+1 on the node', got(1) === 1 && got(0) === 0);
  check('Minecraft on a range gets the PROXY header', nodeSrv[1].conns[0].data.subarray(0, 12).equals(PROXY_SIG));
  check('PROXY header carries the joined port', nodeSrv[1].conns[0].data.readUInt16BE(26) === R + 1);

  // web map / HTTP on R: forwarded raw, no PROXY header
  const httpReply = await new Promise((resolve) => {
    const s = net.connect(R, '127.0.0.1', () => s.write('GET / HTTP/1.1\r\nHost: map\r\n\r\n'));
    let rep = '';
    s.on('data', (d) => (rep += d));
    setTimeout(() => (s.destroy(), resolve(rep)), 500);
  });
  check('non-Minecraft TCP (HTTP) forwarded on an "any" range', got(0) === 1 && httpReply.includes(`ACK:${R}`));
  check('raw TCP gets no PROXY header (web maps would choke on it)', nodeSrv[0].conns[0].data.toString().startsWith('GET / HTTP/1.1'));

  // server-speaks-first (Votifier) on R+2: client sends nothing, still gets the greeting
  const greet = await new Promise((resolve) => {
    const s = net.connect(R + 2, '127.0.0.1');
    let rep = '';
    s.on('data', (d) => (rep += d));
    setTimeout(() => (s.destroy(), resolve(rep)), 1600);
  });
  check('server-first protocol (Votifier) works through an "any" range', greet.includes('VOTIFIER 2.0'));

  // priorities: exact port > domain > range
  await api('POST', '/api/routes', { name: 'Exact', port: R + 3, backend: `127.0.0.1:${B.port()}` });
  await api('POST', '/api/routes', { name: 'Dom', host: 'special.dreamnodes.cloud', backend: `127.0.0.1:${C.port()}` });
  await wait(200);
  c0 = count();
  await client(R + 3, 'x.example.com');
  await wait(100);
  check('exact port route beats the range', count().B === c0.B + 1 && got(3) === 0);
  c0 = count();
  await client(R + 1, 'special.dreamnodes.cloud');
  await wait(100);
  check('domain route beats the range', count().C === c0.C + 1 && got(1) === 1);
  c0 = count();
  await client(R + 1, 'anything-else.example.com');
  await wait(100);
  check('everything else on the range still goes to the same port', got(1) === 2);

  // minecraft-only range drops non-Minecraft traffic
  await api('POST', '/api/routes', { name: 'Node1', port: `${R}-${R + 3}`, backend: '127.0.0.2', proxyProtocol: true });
  await wait(200);
  const before0 = got(0);
  await new Promise((resolve) => {
    const s = net.connect(R, '127.0.0.1', () => s.write('GET / HTTP/1.1\r\n\r\n'));
    s.on('close', resolve);
    s.on('error', resolve);
    setTimeout(() => (s.destroy(), resolve()), 500);
  });
  await wait(100);
  check('Minecraft-only range drops non-Minecraft traffic', got(0) === before0);
  await client(R, 'mc.example.com');
  await wait(100);
  check('Minecraft-only range still routes Minecraft', got(0) === before0 + 1);

  // loop guard: same-port backend = the gateway's own address
  const L = (await freeRun(1));
  await api('POST', '/api/routes', { name: 'Loop', port: L, backend: '127.0.0.1' });
  await wait(200);
  const loopRes = await client(L, 'x.example.com');
  check('same-port route back to the gateway itself is refused (no loop)', loopRes.reply.length > 0 && gateway.stats.active < 5);

  // validation
  check('API rejects a range bigger than the limit', (await api('POST', '/api/routes', { port: '1000-30000', backend: '1.2.3.4' })).status === 400);
  check('API rejects a backend without port when there is no port to copy', (await api('POST', '/api/routes', { host: 'a.example.com', backend: '1.2.3.4' })).status === 400);
  check('API rejects "any" mode with a domain', (await api('POST', '/api/routes', { host: 'a.example.com', port: 5000, backend: '1.2.3.4', mode: 'any' })).status === 400);
  check('API rejects a range containing the admin port', (await api('POST', '/api/routes', { port: `${aport - 1}-${aport + 1}`, backend: '1.2.3.4' })).status === 400);

  // delete the range by its match -> its ports close
  const delR = await api('DELETE', `/api/routes?port=${R}-${R + 3}`);
  check('API deletes a range route by its range', delR.status === 200 && delR.body.removed === 1);
  await wait(200);
  const st11b = (await api('GET', '/api/status')).body;
  check('range ports close (exact-port route on R+3 stays)', !st11b.ports.some((x) => x.port <= R + 1 && x.to >= R) && st11b.ports.some((x) => x.port === R + 3));
  nodeSrv.forEach((n) => n.server.close());

  // 12. UDP: Bedrock (Geyser) / Simple Voice Chat through a range, same port on the node
  const dgram = require('dgram');
  gateway.udp.opts.udpUnconfirmedMs = 400; // short timers for the test
  gateway.udp.opts.udpIdleMs = 800;
  const syncAll = () => {
    gateway.syncPorts(routes.listenPorts(), { reserved: [aport] });
    gateway.syncUdpPorts(routes.udpPorts());
  };
  routes.removeAllListeners('reload');
  routes.on('reload', syncAll);

  const U = await freeRun(3); // U..U+2
  const udpNode = []; // fake Geyser servers: echo "PONG:<port>:<payload>" — except U+2 stays silent
  for (let i = 0; i < 3; i++) {
    const sock = dgram.createSocket('udp4');
    const rec = { sock, got: [], peers: new Set() };
    sock.on('message', (m, r) => {
      rec.got.push(m.toString());
      rec.peers.add(`${r.address}:${r.port}`);
      if (i !== 2) sock.send(`PONG:${U + i}:${m}`, r.port, r.address);
    });
    await new Promise((r) => sock.bind(U + i, '127.0.0.2', r));
    udpNode.push(rec);
  }
  const udpAsk = (port, payload, { from } = {}) =>
    new Promise((resolve) => {
      const c = from || dgram.createSocket('udp4');
      const replies = [];
      const onMsg = (m) => replies.push(m.toString());
      c.on('message', onMsg);
      c.send(payload, port, '127.0.0.1');
      setTimeout(() => {
        c.removeListener('message', onMsg);
        if (!from) c.close();
        resolve(replies);
      }, 250);
    });

  const ru = await api('POST', '/api/routes', { name: 'Node1 UDP', port: `${U}-${U + 2}`, backend: '127.0.0.2', udp: true, mode: 'any' });
  check('API: range route with UDP accepted', ru.status === 200 && ru.body.route.udp === true);
  await wait(250);
  const stU = (await api('GET', '/api/status')).body;
  check('UDP ports opened for the range', stU.udpPorts.some((x) => x.port === U && x.to === U + 2 && x.state === 'listening'));
  check('TCP ports opened for the same range too', stU.ports.some((x) => x.port <= U && x.to >= U + 2));

  const player = dgram.createSocket('udp4');
  await new Promise((r) => player.bind(0, '127.0.0.1', r));
  let rep = await udpAsk(U + 1, 'unconnected-ping', { from: player });
  check('UDP on U+1 reaches the node on the same port and the reply comes back', rep.length === 1 && rep[0] === `PONG:${U + 1}:unconnected-ping`);
  rep = await udpAsk(U + 1, 'second', { from: player });
  check('second datagram reuses the same session', rep[0] === `PONG:${U + 1}:second` && udpNode[1].peers.size === 1);
  rep = await udpAsk(U, 'other-port');
  check('another port in the range goes to its own port', rep[0] === `PONG:${U}:other-port`);
  check('status counts UDP sessions', (await api('GET', '/api/status')).body.stats.udpSessions >= 2);

  // backend never answers -> session is "unconfirmed" and expires quickly (flood guard)
  await udpAsk(U + 2, 'junk');
  check('datagram to a silent backend still forwarded', udpNode[2].got.includes('junk'));
  const sessBefore = gateway.udp.sessionCount;
  await wait(gateway.udp.opts.udpUnconfirmedMs + gateway.udp.opts.udpSweepMs + 200);
  check('unanswered session expires after a few seconds', gateway.udp.sessionCount < sessBefore);

  // confirmed sessions expire after the idle time
  await wait(gateway.udp.opts.udpIdleMs + gateway.udp.opts.udpSweepMs + 200);
  check('idle confirmed sessions are closed', gateway.udp.sessionCount === 0);

  // per-IP cap: one source IP can't open unlimited sessions
  gateway.udp.opts.udpMaxPerIp = 3;
  const many = [];
  for (let i = 0; i < 6; i++) many.push(udpAsk(U + 1, `flood${i}`));
  const res = await Promise.all(many);
  check('per-IP session cap drops the extra sources', res.filter((r) => r.length).length === 3 && gateway.stats.udpDropped >= 3);
  gateway.udp.opts.udpMaxPerIp = 40;

  // exact-port UDP route beats the range
  const solo = dgram.createSocket('udp4');
  solo.on('message', (m, r) => solo.send(`SOLO:${m}`, r.port, r.address));
  await new Promise((r) => solo.bind(0, '127.0.0.2', r));
  await api('POST', '/api/routes', { name: 'Solo', port: U + 1, backend: `127.0.0.2:${solo.address().port}`, udp: true });
  await wait(250);
  rep = await udpAsk(U + 1, 'x');
  check('exact-port UDP route beats the range', rep[0] === 'SOLO:x');

  // validation
  check('API rejects UDP without a port', (await api('POST', '/api/routes', { host: 'b.example.com', backend: '1.2.3.4:19132', udp: true })).status === 400);
  check('API rejects UDP with a domain', (await api('POST', '/api/routes', { host: 'b.example.com', port: 19132, backend: '1.2.3.4', udp: true })).status === 400);
  check('API rejects UDP bound to a front IP', (await api('POST', '/api/routes', { ip: '127.0.0.1', port: 19132, backend: '1.2.3.4', udp: true })).status === 400);
  check('route list shows udp', (await api('GET', '/api/routes')).body.routes.some((r) => r.udp && r.port === `${U}-${U + 2}`));

  // removing the routes closes the UDP ports
  await api('DELETE', `/api/routes?port=${U}-${U + 2}`);
  await api('DELETE', `/api/routes?port=${U + 1}`);
  await wait(250);
  check('UDP ports close when no route uses them', !(await api('GET', '/api/status')).body.udpPorts.some((x) => x.port >= U && x.port <= U + 2));
  const after = await udpAsk(U + 1, 'gone');
  check('nothing answers on a closed UDP port', after.length === 0);
  player.close();
  solo.close();
  udpNode.forEach((n) => n.sock.close());

  // 13. Bedrock real IP: PROXY v2 (DGRAM) on the first datagram, as Geyser's RakNet library expects.
  //     The fake Geyser below follows CloudburstMC RakProxyServerHandler: unknown sender without a
  //     header -> ignored; header -> remember sender->client address (expires after silence) and
  //     strip it; known sender -> pass through as is.
  const MAGIC = Buffer.from('00ffff00fefefefefdfdfdfd12345678', 'hex');
  const unconnectedPing = Buffer.concat([Buffer.from([0x01]), Buffer.alloc(8), MAGIC, Buffer.alloc(8)]);
  const frame = Buffer.from([0x84, 0x00, 0x00, 0x01, 0x40, 0x00, 0x10, 0xaa]); // a connected RakNet frame
  const voice = Buffer.from([0xff, 0x01, 0x02, 0x03, 0x04]); // Simple Voice Chat packets start with 0xFF
  const G = await freeRun(2);
  const geyser = { sock: dgram.createSocket('udp4'), map: new Map(), headers: [], ignored: 0, raw: [] };
  const GEYSER_FORGET_MS = 600;
  geyser.sock.on('message', (m, r) => {
    const sender = `${r.address}:${r.port}`;
    const known = geyser.map.get(sender);
    const hasHeader = m.length >= 16 && m.subarray(0, 12).equals(PROXY_SIG);
    if (known && Date.now() - known.last < GEYSER_FORGET_MS) {
      known.last = Date.now();
      geyser.raw.push(m);
      return geyser.sock.send(Buffer.concat([Buffer.from(`GEYSER:${known.ip}:`), m.subarray(0, 1)]), r.port, r.address);
    }
    if (!hasHeader) {
      if (m[0] === 0xff) { geyser.raw.push(m); return geyser.sock.send('VOICE-OK', r.port, r.address); } // voice-chat stand-in
      geyser.ignored += 1;
      return;
    }
    const len = m.readUInt16BE(14);
    const hdr = m.subarray(0, 16 + len);
    geyser.headers.push(hdr);
    const ip = [...hdr.subarray(16, 20)].join('.');
    geyser.map.set(sender, { ip, last: Date.now() });
    const payload = m.subarray(16 + len);
    geyser.raw.push(payload);
    geyser.sock.send(Buffer.concat([Buffer.from(`GEYSER:${ip}:`), payload.subarray(0, 1)]), r.port, r.address);
  });
  await new Promise((r) => geyser.sock.bind(G, '127.0.0.2', r));
  gateway.udp.opts.udpProxiedIdleMs = 400; // shorter than the fake Geyser's 600 ms memory, like 8 s vs 10 s
  gateway.udp.opts.udpUnconfirmedMs = 400;

  const rb = await api('POST', '/api/routes', { name: 'Bedrock', port: `${G}-${G + 1}`, backend: '127.0.0.2', udp: true, udpProxyProtocol: true, mode: 'any' });
  check('API: UDP route with Bedrock real IP accepted', rb.status === 200 && rb.body.route.udpProxyProtocol === true);
  await wait(250);

  const bp = dgram.createSocket('udp4');
  await new Promise((r) => bp.bind(0, '127.0.0.1', r));
  rep = await udpAsk(G, unconnectedPing, { from: bp });
  check('Bedrock ping reaches Geyser with the player IP', rep.length === 1 && rep[0].startsWith('GEYSER:127.0.0.1:'));
  const h0 = geyser.headers[0];
  check('header is PROXY v2 PROXY + UDP4 (0x21, 0x12)', h0 && h0[12] === 0x21 && h0[13] === 0x12);
  check('header carries the player source port', h0 && h0.readUInt16BE(24) === bp.address().port);
  check('header carries the front port', h0 && h0.readUInt16BE(26) === G);
  check('payload after the header is the untouched ping', geyser.raw[0].equals(unconnectedPing));
  rep = await udpAsk(G, frame, { from: bp });
  check('next datagram of the session has no header (Geyser reuses the address)', geyser.headers.length === 1 && rep[0].startsWith('GEYSER:127.0.0.1:') && geyser.raw[geyser.raw.length - 1].equals(frame));

  // voice chat on the same port range gets no header
  rep = await udpAsk(G, voice);
  check('voice chat on the same range gets no PROXY header', rep[0] === 'VOICE-OK' && geyser.headers.length === 1);

  // silence longer than Geyser remembers -> DreamGate opens a fresh session with a new header
  await wait(gateway.udp.opts.udpProxiedIdleMs + gateway.udp.opts.udpSweepMs + 200);
  rep = await udpAsk(G, frame, { from: bp });
  check('after a silence, a connected frame starts a fresh session with a new header', geyser.headers.length === 2 && rep.length === 1 && geyser.ignored === 0);

  // route without Bedrock real IP -> no header, so a proxy-protocol Geyser would ignore it
  await api('POST', '/api/routes', { name: 'Bedrock', port: `${G}-${G + 1}`, backend: '127.0.0.2', udp: true, mode: 'any' });
  await wait(250);
  await udpAsk(G, unconnectedPing);
  check('without the option, no header is sent', geyser.headers.length === 2 && geyser.ignored === 1);
  check('isBedrock: ping yes, frame yes, voice no', (() => { const { isBedrock } = require('../lib/udp'); return isBedrock(unconnectedPing) && isBedrock(frame) && !isBedrock(voice); })());
  const rbx = await api('POST', '/api/routes', { name: 'X', port: 5555, backend: '127.0.0.2', udpProxyProtocol: true });
  check('Bedrock real IP is ignored on a route without UDP', rbx.status === 200 && !rbx.body.route.udpProxyProtocol);
  await api('DELETE', '/api/routes?port=5555');
  await api('DELETE', `/api/routes?port=${G}-${G + 1}`);
  bp.close();
  geyser.sock.close();

  // 14. Drop diagnostics: who cut a Java connection, and the gateway never crashes on resets
  {
    const logs = [];
    const R2 = new RouteTable(routesFile);
    const gw2 = new Gateway(R2, { log: (k, m) => logs.push(`[${k}] ${m}`) });
    await new Promise((r) => gw2.listen(0, '127.0.0.1', r));
    const g2 = gw2.server.address().port;
    const socks = [];
    const be = net.createServer((sock) => { socks.push(sock); sock.on('error', () => {}); sock.on('data', () => {}); });
    await new Promise((r) => be.listen(0, '127.0.0.1', r));
    fs.writeFileSync(routesFile, JSON.stringify({ routes: [{ name: 'Drop', host: 'drop.dreamnodes.cloud', backend: `127.0.0.1:${be.address().port}` }] }));
    R2.load();
    const player = () =>
      new Promise((resolve) => {
        const c = net.connect(g2, '127.0.0.1', () => { c.write(handshake('drop.dreamnodes.cloud', 2)); c.write(loginStart('Dropper')); });
        c.on('error', () => {});
        setTimeout(() => resolve(c), 150);
      });
    // server side resets the connection (like the node / its network dropping it)
    await player();
    socks[socks.length - 1].resetAndDestroy();
    await wait(150);
    check('server-side reset logged as a drop on the server side', logs.some((l) => l.startsWith('[drop]') && /cut on the server side \(ECONNRESET\)/.test(l)));
    // player side resets (like the player's network / the front path dropping it)
    const c2 = await player();
    c2.resetAndDestroy();
    await wait(150);
    check('player-side reset logged as a drop on the player side', logs.some((l) => l.startsWith('[drop]') && /cut on the player side \(ECONNRESET\)/.test(l)));
    // normal leave is not a drop
    const c3 = await player();
    c3.end();
    await wait(150);
    check('a normal leave is logged as "player left", not a drop', logs.some((l) => l.startsWith('[route]') && /player left/.test(l)) && gw2.stats.drops === 2);
    // a backend error after the connection is up must not throw (process would crash)
    let crashed = null;
    const onCrash = (e) => (crashed = e);
    process.once('uncaughtException', onCrash);
    await player();
    const s = socks[socks.length - 1];
    s.destroy(new Error('boom'));
    await wait(150);
    process.removeListener('uncaughtException', onCrash);
    check('gateway survives backend errors without crashing', crashed === null);
    gw2.close();
    be.close();
  }

  // 15. The 1.4.1 crash: on an any-TCP port with a same-port backend, a client that
  // connects and hangs up before the raw wait ends made the gateway dial port undefined.
  {
    const logs = [];
    const R3 = new RouteTable(routesFile);
    const gw3 = new Gateway(R3, { log: (k, m) => logs.push(`[${k}] ${m}`), rawWaitMs: 200 });
    await new Promise((r) => gw3.listen(0, '127.0.0.1', r));
    const g3 = gw3.server.address().port;
    fs.writeFileSync(routesFile, JSON.stringify({ routes: [{ name: 'Scan', port: g3, backend: '127.0.0.1', mode: 'any' }] }));
    R3.load();
    let crashed = null;
    const onCrash = (e) => (crashed = e);
    process.on('uncaughtException', onCrash);
    for (let i = 0; i < 20; i++) {
      const c = net.connect(g3, '127.0.0.1', () => c.destroy()); // scanner: open, close, say nothing
      c.on('error', () => {});
    }
    for (let i = 0; i < 5; i++) {
      const c = net.connect(g3, '127.0.0.1', () => c.resetAndDestroy());
      c.on('error', () => {});
    }
    await wait(600);
    process.removeListener('uncaughtException', onCrash);
    check('scanner hang-ups on an any-TCP port never crash the gateway', crashed === null);
    check('…and are not dialed onward', !logs.some((l) => /cannot dial|undefined/.test(l)) && gw3.stats.active === 0);
    gw3.close();
  }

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
