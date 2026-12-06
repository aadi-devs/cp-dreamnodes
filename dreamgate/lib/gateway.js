'use strict';
// The gateway: accept a Minecraft client, read the hostname it connected with,
// look up the backend, open an outbound TCP connection to it, (optionally) send a
// PROXY protocol header, replay the bytes we already read, then pipe both ways.
//
// Outbound TCP to the backend is deliberate: it survived DDoS mitigation in testing
// where an inbound WireGuard/UDP tunnel did not.

const net = require('net');
const { parseHandshake, buildKickPacket, buildStatusResponse, notMinecraft } = require('./mcproto');
const { buildV2Header } = require('./proxyproto');
const { compressPorts } = require('./routes');
const { UdpRelay, UDP_DEFAULTS } = require('./udp');

const DEFAULTS = {
  handshakeTimeoutMs: 7000, // drop a client that connects but never sends a valid handshake
  connectTimeoutMs: 8000, // give up dialing a backend after this
  idleTimeoutMs: 0, // 0 = no idle timeout once connected (Minecraft keep-alives handle it)
  maxConnections: 20000,
  maxConnPerIp: 200, // cheap guard against a single IP opening floods
  rawWaitMs: 1000, // "any" routes: a client silent this long is forwarded as plain TCP (server-speaks-first, e.g. Votifier)
  retryPortsMs: 60000, // retry ports another program was holding
  kickMessage: 'This server address is not set up here.',
  ...UDP_DEFAULTS,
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
    this.udp = new UdpRelay(routeTable, this.opts, this.log);
    // UDP counters show up next to the TCP ones in /api/status
    this.stats = new Proxy(this.stats, {
      get: (t, k) => (k in this.udp.stats ? this.udp.stats[k] : t[k]),
      ownKeys: (t) => [...Reflect.ownKeys(t), ...Object.keys(this.udp.stats)],
      getOwnPropertyDescriptor: (t, k) =>
        k in this.udp.stats ? { value: this.udp.stats[k], enumerable: true, configurable: true } : Reflect.getOwnPropertyDescriptor(t, k),
    });
  }

  /** Open/close UDP listeners for routes with udp on. */
  syncUdpPorts(ports) {
    this.udp.listenHost = this.listenHost;
    this.udp.sync(ports);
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
    this._lastSync = { ports, opts };
    if (!this._retryTimer) {
      // ports held by another program (e.g. Velocity) are retried, so freeing them later just works
      this._retryTimer = setInterval(() => this._lastSync && this.syncPorts(this._lastSync.ports, { ...this._lastSync.opts, quiet: true }), this.opts.retryPortsMs || 60000);
      this._retryTimer.unref();
    }
    const reserved = opts.reserved || [];
    const want = new Set(ports.filter((p) => p !== this.mainPort && !reserved.includes(p)));
    const closed = [];
    for (const [port, entry] of this.listeners) {
      if (entry.main || want.has(port)) continue;
      entry.server.close();
      this.listeners.delete(port);
      closed.push(port);
    }
    if (closed.length) this.log('info', `closed ${closed.length} port(s) no route uses any more: ${compressPorts(closed)}`);

    // open the missing ones; report the batch in one line instead of one per port
    const opened = [];
    const failed = new Map(); // error text -> ports
    let pending = 0;
    const finish = () => {
      if (--pending > 0) return;
      if (opened.length) this.log('info', `listening on ${opened.length} new port(s): ${compressPorts(opened)}`);
      for (const [err, list] of failed) this.log('error', `cannot open ${list.length} port(s) — ${err}: ${compressPorts(list)} (retrying every minute)`);
    };
    for (const port of want) {
      const existing = this.listeners.get(port);
      if (existing && existing.state !== 'error') continue;
      const wasError = existing ? existing.error : null;
      const server = this._makeServer();
      const entry = { server, port, state: 'opening', error: null, main: false };
      this.listeners.set(port, entry);
      pending++;
      server.once('listening', () => {
        entry.state = 'listening';
        opened.push(port);
        finish();
      });
      server.on('error', (e) => {
        if (entry.state === 'listening') {
          // runtime error on a working port (e.g. accept failing): log it, keep serving
          this.log('error', `port ${port}: ${e.code || e.message}`);
          return;
        }
        if (entry.state === 'error') return;
        entry.state = 'error';
        entry.error = e.code === 'EADDRINUSE' ? 'port already in use by another program' : e.code === 'EMFILE' ? 'too many open files (raise LimitNOFILE)' : e.message;
        // only report ports whose problem is new (retries and repeat reloads stay quiet)
        if (wasError !== entry.error) {
          if (!failed.has(entry.error)) failed.set(entry.error, []);
          failed.get(entry.error).push(port);
        }
        finish();
      });
      server.listen(port, this.listenHost);
    }
    for (const p of reserved) {
      if (ports.includes(p) && !opts.quiet) this.log('warn', `port ${p} is reserved (admin API) — routes on it are ignored`);
    }
  }

  /**
   * Listener status for the admin API, compacted: runs of listening ports become one
   * entry {port, to, count}; errors are listed per port (capped).
   */
  ports() {
    const all = [...this.listeners.values()].sort((a, b) => a.port - b.port);
    const out = [];
    let errors = 0;
    for (const e of all) {
      if (e.state === 'listening' && !e.main) {
        const last = out[out.length - 1];
        if (last && last.state === 'listening' && !last.main && last.to === e.port - 1) {
          last.to = e.port;
          last.count += 1;
          continue;
        }
        out.push({ port: e.port, to: e.port, count: 1, main: false, state: 'listening', error: null });
        continue;
      }
      if (e.state === 'error' && ++errors > 200) continue;
      out.push({ port: e.port, to: e.port, count: 1, main: e.main, state: e.state, error: e.error });
    }
    return out;
  }

  /** Totals for the admin API. */
  portTotals() {
    const t = { listening: 0, error: 0, opening: 0 };
    for (const e of this.listeners.values()) t[e.state] = (t[e.state] || 0) + 1;
    return t;
  }

  close(cb) {
    clearInterval(this._retryTimer);
    this.udp.close();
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
    // Read the socket's addresses once, now: after the player hangs up they read as
    // undefined, and dialing a backend with an undefined port throws and kills the process.
    const listenPort = client.localPort;
    const listenIp = (client.localAddress || '').replace(/^::ffff:/, '');
    const conn = { listenPort, listenIp, localAddress: client.localAddress, remotePort: client.remotePort };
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
    client.setKeepAlive(true, 15000);

    const cleanupClient = () => {
      const n = (this.perIp.get(ip) || 1) - 1;
      if (n <= 0) this.perIp.delete(ip);
      else this.perIp.set(ip, n);
      this.active -= 1;
      this.stats.active = this.active;
    };
    client.once('close', () => {
      cleanupClient();
      clearTimeout(hsTimer);
      clearTimeout(rawTimer);
    });

    // An "any" route on this port lets non-Minecraft traffic through as plain TCP.
    const hostless = this.routes.lookup('', listenPort, listenIp, { hostless: true });
    const rawRoute = hostless && hostless.mode === 'any' ? hostless : null;

    const hsTimer = setTimeout(() => {
      if (!done) {
        done = true;
        client.destroy();
      }
    }, this.opts.handshakeTimeoutMs);

    const stopReading = () => {
      client.removeListener('data', onData);
      // Removing the 'data' listener does NOT pause a flowing socket: anything the
      // player sends while we dial the backend (the Login Start packet) would be
      // emitted to nobody and lost. Pause so it buffers until pipe() resumes it.
      client.pause();
      clearTimeout(hsTimer);
      clearTimeout(rawTimer);
    };

    const fail = (reason, kick, nextState, protocol) => {
      if (done) return;
      done = true;
      clearTimeout(hsTimer);
      clearTimeout(rawTimer);
      this.stats.rejected += 1;
      this.log('reject', `${ip}: ${reason}`);
      if (kick && nextState === 2) client.end(buildKickPacket(kick));
      else if (kick && nextState === 1) client.end(buildStatusResponse(kick, protocol));
      else client.destroy();
    };

    // Not Minecraft (web map, Votifier, plugin API…): forward the bytes as they are.
    const goRaw = () => {
      if (done) return;
      done = true;
      if (client.destroyed) return; // the player already left: nothing to forward
      stopReading();
      this._connectBackend(client, rawRoute, buf, ip, '', null, { raw: true, conn });
    };
    // Server-speaks-first protocols (Votifier) send nothing until greeted: forward after a pause.
    const rawTimer = rawRoute ? setTimeout(goRaw, this.opts.rawWaitMs) : null;

    const onData = (chunk) => {
      if (done) return;
      buf = Buffer.concat([buf, chunk]);
      if (rawRoute && notMinecraft(buf)) return goRaw(); // web map, API… no need to wait
      let hs;
      try {
        hs = parseHandshake(buf);
      } catch (e) {
        if (rawRoute) return goRaw();
        return fail(`bad handshake (${e.message})`);
      }
      if (hs.incomplete) {
        if (buf.length > 4096) return rawRoute ? goRaw() : fail('handshake too large');
        return; // wait for more
      }
      done = true;
      stopReading();

      const hostname = hs.legacy ? '' : hs.hostname;
      const route = this.routes.lookup(hostname, listenPort, listenIp);
      if (!route) {
        done = false; // let fail() run
        return fail(
          `no route for "${hostname || '(legacy ping)'}" on ${listenIp}:${listenPort}`,
          this.opts.kickMessage,
          hs.nextState || 2,
          hs.protocol
        );
      }
      this._connectBackend(client, route, buf, ip, hostname, hs, { conn });
    };
    client.on('data', onData);
    client.on('error', () => {}); // handled by close
  }

  _connectBackend(client, route, pending, ip, hostname, hs, opts = {}) {
    const raw = Boolean(opts.raw);
    const conn = opts.conn || { listenPort: client.localPort, listenIp: (client.localAddress || '').replace(/^::ffff:/, ''), localAddress: client.localAddress, remotePort: client.remotePort };
    let settled = false;
    if (client.destroyed || !conn.listenPort) return void client.destroy(); // player gone before we could dial
    // backend without a port = the same port the player joined on
    const bPort = route.backend.port || conn.listenPort;
    const bHost = route.backend.host;
    const target = `${bHost}:${bPort}`;
    const kickable = !raw && hs && (hs.nextState || 2) === 2;

    // never dial ourselves on the port we're answering (would loop forever)
    const local = conn.listenIp;
    const wildcard = this.listenHost === '0.0.0.0' || this.listenHost === '::';
    const loopback = /^127\./.test(bHost) || bHost === '::1';
    if (bPort === conn.listenPort && (bHost === local || bHost === '0.0.0.0' || (wildcard && loopback))) {
      this.stats.rejected += 1;
      this.log('reject', `${ip}: route ${route.name} points back at this gateway (${target}) — refusing to loop`);
      if (kickable) client.end(buildKickPacket(`${route.name} is misconfigured.`));
      else client.destroy();
      return;
    }

    let backend;
    try {
      backend = net.connect({ host: bHost, port: bPort });
    } catch (e) {
      // a bad backend must cost one connection, never the whole gateway
      this.stats.rejected += 1;
      this.log('reject', `${ip}: cannot dial ${target} (${e.code || e.message})`);
      client.destroy();
      return;
    }
    backend.setNoDelay(true);
    backend.setKeepAlive(true, 15000);
    backend.setTimeout(this.opts.connectTimeoutMs);

    // Who ended the connection first, and why — logged when it closes, so random
    // disconnects can be traced to the player's side or the server's side.
    const t0 = Date.now();
    let first = null; // { side: 'player' | 'server', how: 'quit' | 'closed' | <error code> }
    const mark = (side, how) => {
      if (!first) first = { side, how };
    };
    client.on('end', () => mark('player', 'quit'));
    client.on('error', (e) => mark('player', e.code || e.message));
    backend.on('end', () => mark('server', 'closed'));

    backend.once('connect', () => {
      settled = true;
      backend.setTimeout(0);
      try {
        // PROXY header only on Minecraft connections: a backend's web map or Votifier
        // port doesn't expect one, while the Minecraft port (proxy-protocol: true) does.
        if (route.proxyProtocol && !raw) {
          const header = buildV2Header(
            { address: ip, port: conn.remotePort || 0 },
            { address: conn.localAddress || bHost, port: conn.listenPort || bPort }
          );
          backend.write(header);
        }
        if (pending.length) backend.write(pending); // replay handshake + any login bytes already received
      } catch {
        /* pipes below will clean up */
      }
      client.pipe(backend);
      backend.pipe(client);
      this.stats.routed += 1;
      if (raw) this.stats.rawRouted = (this.stats.rawRouted || 0) + 1;
      this.log('route', `${ip} via :${conn.listenPort} -> ${route.name} (${target})${raw ? ' tcp' : ''}${route.proxyProtocol && !raw ? ' +proxy' : ''}`);
    });

    const killBoth = () => {
      client.destroy();
      backend.destroy();
    };
    backend.once('timeout', () => {
      if (!settled) {
        this.stats.rejected += 1;
        this.log('reject', `${ip}: backend ${target} timed out`);
        if (kickable) client.end(buildKickPacket(`${route.name} is not responding right now.`));
        else client.destroy();
        backend.destroy();
      } else killBoth();
    });
    backend.on('error', (e) => {
      if (settled) mark('server', e.code || e.message);
      if (backend._dgErrorSeen) return; // a socket can error more than once; handle it once, never crash
      backend._dgErrorSeen = true;
      if (!settled) {
        this.stats.rejected += 1;
        this.log('reject', `${ip}: backend ${target} error (${e.code || e.message})`);
        if (kickable) client.end(buildKickPacket(`${route.name} is offline right now.`));
        else client.destroy();
      } else killBoth();
    });
    backend.once('close', () => client.destroy());
    client.once('close', () => {
      backend.destroy();
      if (!settled || raw) return;
      const secs = Math.round((Date.now() - t0) / 1000);
      const dur = secs >= 3600 ? `${Math.floor(secs / 3600)}h ${Math.floor((secs % 3600) / 60)}m` : secs >= 60 ? `${Math.floor(secs / 60)}m ${secs % 60}s` : `${secs}s`;
      const f = first || { side: 'unknown', how: 'closed' };
      const normal = f.how === 'quit' || (f.side === 'server' && f.how === 'closed');
      const what =
        f.how === 'quit' ? 'player left' : f.side === 'server' && f.how === 'closed' ? 'server closed it (kick/stop)' : `cut on the ${f.side} side (${f.how})`;
      // normal leaves are verbose-only; anything that looks like a network drop is always logged
      this.log(normal ? 'route' : 'drop', `${ip} -> ${route.name} (${target}): ${what} after ${dur}`);
      if (!normal) this.stats.drops = (this.stats.drops || 0) + 1;
    });
  }
}

module.exports = { Gateway, DEFAULTS };
