'use strict';
// The gateway: accept a Minecraft client, read the hostname it connected with,
// look up the backend, open an outbound TCP connection to it, (optionally) send a
// PROXY protocol header, replay the bytes we already read, then pipe both ways.
//
// Outbound TCP to the backend is deliberate: it survived DDoS mitigation in testing
// where an inbound WireGuard/UDP tunnel did not.

const net = require('net');
const { parseHandshake, buildKickPacket, buildStatusResponse } = require('./mcproto');
const { buildV2Header } = require('./proxyproto');

const DEFAULTS = {
  handshakeTimeoutMs: 7000, // drop a client that connects but never sends a valid handshake
  connectTimeoutMs: 8000, // give up dialing a backend after this
  idleTimeoutMs: 0, // 0 = no idle timeout once connected (Minecraft keep-alives handle it)
  maxConnections: 20000,
  maxConnPerIp: 200, // cheap guard against a single IP opening floods
  kickMessage: 'This server address is not set up here.',
};

class Gateway {
  constructor(routeTable, opts = {}) {
    this.routes = routeTable;
    this.opts = { ...DEFAULTS, ...opts };
    this.perIp = new Map(); // ip -> active count
    this.active = 0;
    this.stats = { accepted: 0, routed: 0, rejected: 0, active: 0 };
    this.log = opts.log || (() => {});
    this.listenHost = '0.0.0.0';
    this.mainPort = null;
    // port -> { server, port, state: 'opening'|'listening'|'error', error }
    this.listeners = new Map();
    this.server = this._makeServer(); // the main listener (kept for compatibility)
  }

  _makeServer() {
    return net.createServer({ pauseOnConnect: false }, (s) => this._onClient(s));
  }

  /** Open the main player port. Errors are emitted on gateway.server ('error'). */
  listen(port, host, cb) {
    this.listenHost = host || '0.0.0.0';
    const entry = { server: this.server, port, state: 'opening', error: null, main: true };
    this.listeners.set(port, entry);
    this.server.once('listening', () => {
      entry.state = 'listening';
      entry.port = this.server.address().port; // resolves port 0 in tests
      this.mainPort = entry.port;
      if (entry.port !== port) {
        this.listeners.delete(port);
        this.listeners.set(entry.port, entry);
      }
    });
    this.server.listen(port, this.listenHost, cb);
    return this;
  }

  /**
   * Make the extra listeners match `ports` (from routes): open new ports, close
   * ports no route uses any more. The main port is never closed here. A port that
   * fails to bind (e.g. Velocity already holds it) is logged and retried on the
   * next sync, without affecting the other ports.
   */
  syncPorts(ports, opts = {}) {
    if (this.mainPort == null) return; // main listener not up yet; index.js syncs once it is
    const want = new Set(ports.filter((p) => p !== this.mainPort && !(opts.reserved || []).includes(p)));
    for (const [port, entry] of this.listeners) {
      if (entry.main || want.has(port)) continue;
      entry.server.close();
      this.listeners.delete(port);
      this.log('info', `closed port ${port} (no route uses it)`);
    }
    for (const port of want) {
      const existing = this.listeners.get(port);
      if (existing && existing.state !== 'error') continue;
      const server = this._makeServer();
      const entry = { server, port, state: 'opening', error: null, main: false };
      this.listeners.set(port, entry);
      server.once('listening', () => {
        entry.state = 'listening';
        this.log('info', `listening on ${this.listenHost}:${port}`);
      });
      server.on('error', (e) => {
        entry.state = 'error';
        entry.error = e.code === 'EADDRINUSE' ? 'port already in use by another program' : e.message;
        this.log('error', `cannot open port ${port}: ${entry.error}`);
      });
      server.listen(port, this.listenHost);
    }
    for (const p of opts.reserved || []) {
      if (ports.includes(p)) this.log('warn', `port ${p} is reserved (admin API) — routes on it are ignored`);
    }
  }

  /** Listener status for the admin API. */
  ports() {
    return [...this.listeners.values()]
      .map((e) => ({ port: e.port, main: e.main, state: e.state, error: e.error }))
      .sort((a, b) => a.port - b.port);
  }

  close(cb) {
    const extra = [...this.listeners.values()].filter((e) => !e.main);
    for (const e of extra) e.server.close();
    this.listeners.clear();
    this.server.close(cb);
  }

  _ipOf(sock) {
    const a = sock.remoteAddress || '';
    return a.startsWith('::ffff:') ? a.slice(7) : a;
  }

  _onClient(client) {
    const ip = this._ipOf(client);
    const listenPort = client.localPort;
    const listenIp = (client.localAddress || '').replace(/^::ffff:/, '');
    const perIp = (this.perIp.get(ip) || 0) + 1;
    if (this.active >= this.opts.maxConnections || perIp > this.opts.maxConnPerIp) {
      client.destroy();
      return;
    }
    this.perIp.set(ip, perIp);
    this.active += 1;
    this.stats.accepted += 1;
    this.stats.active = this.active;

    let buf = Buffer.alloc(0);
    let done = false;
    client.setNoDelay(true);

    const cleanupClient = () => {
      const n = (this.perIp.get(ip) || 1) - 1;
      if (n <= 0) this.perIp.delete(ip);
      else this.perIp.set(ip, n);
      this.active -= 1;
      this.stats.active = this.active;
    };
    client.once('close', cleanupClient);

    const hsTimer = setTimeout(() => {
      if (!done) {
        done = true;
        client.destroy();
      }
    }, this.opts.handshakeTimeoutMs);

    const fail = (reason, kick, nextState, protocol) => {
      if (done) return;
      done = true;
      clearTimeout(hsTimer);
      this.stats.rejected += 1;
      this.log('reject', `${ip}: ${reason}`);
      if (kick && nextState === 2) client.end(buildKickPacket(kick));
      else if (kick && nextState === 1) client.end(buildStatusResponse(kick, protocol));
      else client.destroy();
    };

    const onData = (chunk) => {
      if (done) return;
      buf = Buffer.concat([buf, chunk]);
      let hs;
      try {
        hs = parseHandshake(buf);
      } catch (e) {
        return fail(`bad handshake (${e.message})`);
      }
      if (hs.incomplete) {
        if (buf.length > 4096) return fail('handshake too large');
        return; // wait for more
      }
      client.removeListener('data', onData);
      // Removing the 'data' listener does NOT pause a flowing socket: anything the
      // player sends while we dial the backend (the Login Start packet) would be
      // emitted to nobody and lost. Pause so it buffers until pipe() resumes it.
      client.pause();
      clearTimeout(hsTimer);

      const hostname = hs.legacy ? '' : hs.hostname;
      const route = this.routes.lookup(hostname, listenPort, listenIp);
      if (!route) {
        return fail(
          `no route for "${hostname || '(legacy ping)'}" on ${listenIp}:${listenPort}`,
          this.opts.kickMessage,
          hs.nextState || 2,
          hs.protocol
        );
      }
      this._connectBackend(client, route, buf, ip, hostname, hs);
    };
    client.on('data', onData);
    client.on('error', () => {}); // handled by close
  }

  _connectBackend(client, route, pending, ip, hostname, hs) {
    let settled = false;
    const backend = net.connect({ host: route.backend.host, port: route.backend.port });
    backend.setNoDelay(true);
    backend.setTimeout(this.opts.connectTimeoutMs);

    backend.once('connect', () => {
      settled = true;
      backend.setTimeout(0);
      try {
        if (route.proxyProtocol) {
          const header = buildV2Header(
            { address: ip, port: client.remotePort || 0 },
            { address: client.localAddress || route.backend.host, port: client.localPort || route.backend.port }
          );
          backend.write(header);
        }
        backend.write(pending); // replay handshake + any login bytes already received
      } catch {
        /* pipes below will clean up */
      }
      client.pipe(backend);
      backend.pipe(client);
      this.stats.routed += 1;
      this.log('route', `${ip} via :${client.localPort} -> ${route.name} (${route.backend.host}:${route.backend.port})${route.proxyProtocol ? ' +proxy' : ''}`);
    });

    const killBoth = () => {
      client.destroy();
      backend.destroy();
    };
    backend.once('timeout', () => {
      if (!settled) {
        this.stats.rejected += 1;
        this.log('reject', `${ip}: backend ${route.backend.host}:${route.backend.port} timed out`);
        if ((hs.nextState || 2) === 2) client.end(buildKickPacket(`${route.name} is not responding right now.`));
        else client.destroy();
        backend.destroy();
      } else killBoth();
    });
    backend.once('error', (e) => {
      if (!settled) {
        this.stats.rejected += 1;
        this.log('reject', `${ip}: backend ${route.backend.host}:${route.backend.port} error (${e.code || e.message})`);
        if ((hs.nextState || 2) === 2) client.end(buildKickPacket(`${route.name} is offline right now.`));
        else client.destroy();
      } else killBoth();
    });
    backend.once('close', () => client.destroy());
    client.once('close', () => backend.destroy());
    client.once('error', () => {});
  }
}

module.exports = { Gateway, DEFAULTS };
