'use strict';
// Token-protected HTTP API to manage routes live (used by the DreamNodes control
// panel, or curl). Writes routes.json and reloads the table in place — no restart.
// New route ports are opened automatically by the gateway.
// Bind it to localhost and/or put it behind the control panel; never expose it raw.

const http = require('http');
const crypto = require('crypto');
const net = require('net');
const { parseBackend, normHost, normIp, normPorts, portText, routeKey, describeMatch, MAX_RANGE } = require('./routes');

const HOST_RE = /^(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

function safeEqual(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}

function validateRoute(body, opts = {}) {
  const errors = {};
  const host = normHost(body.host);
  const ip = normIp(body.ip);
  const ports = normPorts(body.port);
  const proxyProtocol = Boolean(body.proxyProtocol);
  const mode = body.mode === 'any' ? 'any' : 'minecraft';
  if (host && !HOST_RE.test(host)) errors.host = 'Enter a domain like survival.example.com (or *.example.com), or leave it empty';
  if (ip && !net.isIP(ip)) errors.ip = 'Enter the front VPS IP players connect to, e.g. 2.27.157.201, or leave it empty';
  if (Number.isNaN(ports)) errors.port = `Enter a port (25570) or a range (25500-40000, at most ${MAX_RANGE} ports), or leave it empty`;
  else if (ports) {
    const hit = (opts.reservedPorts || []).find((p) => p >= ports.from && p <= ports.to);
    if (hit) errors.port = `Port ${hit} is used by the admin API — leave it out of the range`;
  }
  if (!host && !ip && !ports && !errors.host && !errors.ip && !errors.port) {
    errors.match = 'Set at least one of: domain, port, or IP';
  }
  const udp = Boolean(body.udp);
  if (udp && !ports && !errors.port) errors.port = 'UDP needs a port or range (UDP carries no domain)';
  else if (udp && host) errors.host = 'UDP routes match by port only — leave the domain empty, or turn UDP off';
  else if (udp && ip) errors.ip = 'UDP routes match by port only — pick “Any IP”, or turn UDP off';
  if (mode === 'any' && host) errors.host = '“Any TCP” routes match by port only — other protocols carry no Minecraft domain';
  const backend = parseBackend(body.backend);
  if (!backend) errors.backend = 'Enter the backend as ip:port (34.131.69.55:25565), or just the IP to use the same port the player joined on';
  else if (!backend.port && !ports) errors.backend = 'Without a port here, players go to the same port they joined on — so set a port or range above';
  const name = String(body.name || host || describeMatch({ ip, ports: Number.isNaN(ports) ? null : ports })).trim().slice(0, 40);
  const route = { name, backend: backend && !backend.port ? backend.host : String(body.backend || '').trim(), proxyProtocol };
  if (host) route.host = host;
  if (ip) route.ip = ip;
  if (ports) route.port = ports.from === ports.to ? ports.from : portText(ports);
  if (mode === 'any') route.mode = 'any';
  if (udp) route.udp = true;
  if (udp && body.udpProxyProtocol) route.udpProxyProtocol = true;
  return { errors, route };
}

function createAdminServer(routeTable, gateway, opts = {}) {
  const token = opts.token;
  const reservedPorts = opts.reservedPorts || [];

  const send = (res, code, obj) => {
    const payload = JSON.stringify(obj);
    res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(payload);
  };

  const removeByKey = (key) => {
    const before = (routeTable.raw.routes || []).length;
    const list = (routeTable.raw.routes || []).filter((r) => routeKey(r) !== key);
    routeTable.save({ ...routeTable.raw, routes: list });
    routeTable.load();
    return before - list.length;
  };

  const server = http.createServer((req, res) => {
    // auth
    const auth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const url = new URL(req.url, 'http://localhost');
    const provided = auth || url.searchParams.get('token') || '';
    if (!token || !provided || provided.length !== token.length || !safeEqual(provided, token)) {
      return send(res, 401, { error: 'unauthorized' });
    }

    const parts = url.pathname.split('/').filter(Boolean); // e.g. ['api','routes']
    const readBody = () =>
      new Promise((resolve) => {
        let data = '';
        req.on('data', (c) => {
          data += c;
          if (data.length > 64 * 1024) req.destroy();
        });
        req.on('end', () => {
          try {
            resolve(data ? JSON.parse(data) : {});
          } catch {
            resolve(null);
          }
        });
      });

    (async () => {
      // GET /api/status
      if (req.method === 'GET' && parts.join('/') === 'api/status') {
        return send(res, 200, {
          ok: true,
          stats: gateway ? gateway.stats : null,
          ports: gateway && gateway.ports ? gateway.ports() : [],
          portTotals: gateway && gateway.portTotals ? gateway.portTotals() : null,
          udpPorts: gateway && gateway.udp ? gateway.udp.ports() : [],
          udpTotals: gateway && gateway.udp ? gateway.udp.totals() : null,
          routes: routeTable.list().length,
          default: routeTable.default ? `${routeTable.default.backend.host}:${routeTable.default.backend.port}` : null,
        });
      }
      // GET /api/routes
      if (req.method === 'GET' && parts.join('/') === 'api/routes') {
        return send(res, 200, {
          ok: true,
          default: routeTable.raw.default || null,
          routes: routeTable.list().map((r) => ({
            name: r.name,
            host: r.host || null,
            ip: r.ip || null,
            port: r.ports ? (r.ports.from === r.ports.to ? r.ports.from : portText(r.ports)) : null,
            match: describeMatch(r),
            backend: r.backend.port ? `${r.backend.host}:${r.backend.port}` : r.backend.host,
            samePort: !r.backend.port,
            proxyProtocol: r.proxyProtocol,
            mode: r.mode,
            udp: Boolean(r.udp),
            udpProxyProtocol: Boolean(r.udpProxyProtocol),
          })),
        });
      }
      // POST /api/routes  (add, or replace the route with the same ip+port+host)
      if (req.method === 'POST' && parts.join('/') === 'api/routes') {
        const body = await readBody();
        if (!body) return send(res, 400, { error: 'invalid JSON' });
        const own = server.address() && server.address().port; // never hand our own port to players
        const { errors, route } = validateRoute(body, { reservedPorts: [...reservedPorts, own].filter(Boolean) });
        if (Object.keys(errors).length) return send(res, 400, { error: 'Check the fields', fields: errors });
        const key = routeKey(route);
        const list = (routeTable.raw.routes || []).filter((r) => routeKey(r) !== key);
        list.push(route);
        routeTable.save({ ...routeTable.raw, routes: list });
        routeTable.load();
        return send(res, 200, { ok: true, route });
      }
      // DELETE /api/routes?host=..&port=..&ip=..   (exactly the route with that match)
      if (req.method === 'DELETE' && parts.join('/') === 'api/routes') {
        const q = url.searchParams;
        const key = routeKey({ host: q.get('host'), port: q.get('port'), ip: q.get('ip') });
        if (key === '*|*|*') return send(res, 400, { error: 'give host, port and/or ip of the route to delete' });
        const removed = removeByKey(key);
        return send(res, removed ? 200 : 404, removed ? { ok: true, removed } : { error: 'no route with that match' });
      }
      // DELETE /api/routes/:host   (domain-only route; kept for older callers)
      if (req.method === 'DELETE' && parts[0] === 'api' && parts[1] === 'routes' && parts[2]) {
        const removed = removeByKey(routeKey({ host: decodeURIComponent(parts[2]) }));
        return send(res, 200, { ok: true, removed });
      }
      // PUT /api/default   { backend: "ip:port" | host | null }
      if (req.method === 'PUT' && parts.join('/') === 'api/default') {
        const body = await readBody();
        if (!body) return send(res, 400, { error: 'invalid JSON' });
        const val = body.backend == null || body.backend === '' ? null : String(body.backend).trim();
        if (val && !(parseBackend(val) && parseBackend(val).port) && !(routeTable.raw.routes || []).some((r) => normHost(r.host) === normHost(val))) {
          return send(res, 400, { error: 'default must be ip:port or an existing route host' });
        }
        routeTable.save({ ...routeTable.raw, default: val });
        routeTable.load();
        return send(res, 200, { ok: true, default: val });
      }
      return send(res, 404, { error: 'not found' });
    })().catch((e) => send(res, 500, { error: e.message }));
  });

  return server;
}

module.exports = { createAdminServer, validateRoute };
