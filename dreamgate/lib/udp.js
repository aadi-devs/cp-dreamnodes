'use strict';
// UDP forwarding for routes with "udp": true — Bedrock (Geyser), Simple Voice Chat, any UDP.
//
// UDP has no connections, so DreamGate keeps a "session" per player address: the first
// datagram from 1.2.3.4:5555 on front port P opens a socket to the backend (same port P
// unless the route sets one), and replies on that socket go back to the player from P.
// Sessions end after a quiet period.
//
// Flood guard: a session only becomes long-lived once the BACKEND answers. Junk from
// spoofed sources (which the backend ignores) expires after a few seconds, and sessions
// are capped per source IP and in total, so a flood can't eat every socket.
//
// Real player IP for Bedrock ("udpProxyProtocol": true): the FIRST datagram of a session
// gets a PROXY v2 (DGRAM) header, which Geyser reads when the gateway's IP is listed in
// its haproxy-protocol-whitelisted-ips. Only Bedrock (RakNet) sessions get it, so Simple
// Voice Chat on the same ports is untouched. Geyser forgets the address after 10 s of
// silence, so these sessions are closed after 8 s of silence and start fresh (new header).
//
// Limits: UDP carries no domain, so UDP routes match by port only.

const dgram = require('dgram');
const net = require('net');
const { compressPorts } = require('./routes');
const { buildV2Header } = require('./proxyproto');

// RakNet "offline message" magic — in every Bedrock unconnected ping / connection request.
const RAKNET_MAGIC = Buffer.from('00ffff00fefefefefdfdfdfd12345678', 'hex');
/** Is this datagram Bedrock (RakNet)? Voice chat packets start with 0xFF and never match. */
function isBedrock(buf) {
  if (!buf.length) return false;
  if (buf.includes(RAKNET_MAGIC)) return true;
  const b = buf[0];
  return (b >= 0x80 && b <= 0x8d) || b === 0xa0 || b === 0xc0; // connected frames, NACK, ACK
}

const UDP_DEFAULTS = {
  udpIdleMs: 60000, // a confirmed session (backend has answered) closes after this much silence
  udpUnconfirmedMs: 5000, // a session the backend never answered closes after this
  udpMaxSessions: 20000,
  udpMaxPerIp: 40,
  udpMaxPending: 64, // datagrams buffered while the backend socket is being set up
  udpSweepMs: 2000,
  udpProxiedIdleMs: 8000, // Bedrock sessions with a PROXY header: under Geyser's 10 s address memory
};

class UdpRelay {
  constructor(routes, opts = {}, log = () => {}) {
    this.routes = routes;
    this.opts = { ...UDP_DEFAULTS, ...opts };
    this.log = log;
    this.listenHost = '0.0.0.0';
    this.listeners = new Map(); // port -> { socket, port, state, error, sessions: Map }
    this.perIp = new Map();
    this.sessionCount = 0;
    this.stats = { udpSessions: 0, udpOpened: 0, udpDropped: 0, udpIn: 0, udpOut: 0 };
    this.sweeper = setInterval(() => this._sweep(), this.opts.udpSweepMs);
    this.sweeper.unref();
  }

  /** Open/close UDP listeners to match `ports`. Busy ports are retried on the next sync. */
  sync(ports, opts = {}) {
    this._last = ports;
    if (!this._retry) {
      this._retry = setInterval(() => this._last && this.sync(this._last, { quiet: true }), this.opts.retryPortsMs || 60000);
      this._retry.unref();
    }
    const want = new Set(ports);
    const closed = [];
    for (const [port, entry] of this.listeners) {
      if (want.has(port)) continue;
      for (const s of entry.sessions.values()) this._end(entry, s);
      try {
        entry.socket.close();
      } catch {
        /* already closed */
      }
      this.listeners.delete(port);
      closed.push(port);
    }
    if (closed.length) this.log('info', `closed ${closed.length} UDP port(s): ${compressPorts(closed)}`);

    const opened = [];
    const failed = new Map();
    let pending = 0;
    const finish = () => {
      if (--pending > 0) return;
      if (opened.length) this.log('info', `listening on ${opened.length} new UDP port(s): ${compressPorts(opened)}`);
      for (const [err, list] of failed) this.log('error', `cannot open ${list.length} UDP port(s) — ${err}: ${compressPorts(list)} (retrying every minute)`);
    };
    for (const port of want) {
      const existing = this.listeners.get(port);
      if (existing && existing.state !== 'error') continue;
      const wasError = existing ? existing.error : null;
      const socket = dgram.createSocket({ type: net.isIPv6(this.listenHost) ? 'udp6' : 'udp4' });
      const entry = { socket, port, state: 'opening', error: null, sessions: new Map() };
      this.listeners.set(port, entry);
      pending++;
      socket.once('listening', () => {
        entry.state = 'listening';
        opened.push(port);
        finish();
      });
      socket.on('error', (e) => {
        if (entry.state !== 'opening') return; // runtime errors on a bound socket are ignored
        entry.state = 'error';
        entry.error = e.code === 'EADDRINUSE' ? 'port already in use by another program' : e.code === 'EMFILE' ? 'too many open files (raise LimitNOFILE)' : e.message;
        if (wasError !== entry.error) {
          if (!failed.has(entry.error)) failed.set(entry.error, []);
          failed.get(entry.error).push(port);
        }
        try {
          socket.close();
        } catch {
          /* never bound */
        }
        finish();
      });
      socket.on('message', (msg, rinfo) => this._onDatagram(entry, msg, rinfo));
      socket.bind(port, this.listenHost);
    }
  }

  _onDatagram(entry, msg, rinfo) {
    this.stats.udpIn += 1;
    const key = `${rinfo.address}|${rinfo.port}`;
    let s = entry.sessions.get(key);
    if (s) {
      s.last = Date.now();
      if (s.ready) s.up.send(msg, (e) => e && this._end(entry, s));
      else if (s.pending.length < this.opts.udpMaxPending) s.pending.push(msg);
      return;
    }
    const route = this.routes.lookupUdp(entry.port);
    if (!route) return void (this.stats.udpDropped += 1);
    const ip = rinfo.address.replace(/^::ffff:/, '');
    const n = this.perIp.get(ip) || 0;
    if (this.sessionCount >= this.opts.udpMaxSessions || n >= this.opts.udpMaxPerIp) return void (this.stats.udpDropped += 1);

    const bHost = route.backend.host;
    const bPort = route.backend.port || entry.port;
    // never forward back into ourselves
    const wildcard = this.listenHost === '0.0.0.0' || this.listenHost === '::';
    if (bPort === entry.port && (bHost === this.listenHost || bHost === '0.0.0.0' || (wildcard && (/^127\./.test(bHost) || bHost === '::1')))) {
      return void (this.stats.udpDropped += 1);
    }

    const up = dgram.createSocket(net.isIPv6(bHost) ? 'udp6' : 'udp4');
    let first = msg;
    const proxied = Boolean(route.udpProxyProtocol) && isBedrock(msg);
    if (proxied) {
      const header = buildV2Header({ address: ip, port: rinfo.port }, { address: this.listenHost === '::' ? '::' : '0.0.0.0', port: entry.port }, { udp: true });
      first = Buffer.concat([header, msg]);
    }
    s = { key, ip, up, route, proxied, last: Date.now(), confirmed: false, ready: false, pending: [first], ended: false };
    entry.sessions.set(key, s);
    this.perIp.set(ip, n + 1);
    this.sessionCount += 1;
    this.stats.udpSessions = this.sessionCount;
    this.stats.udpOpened += 1;

    up.on('error', () => this._end(entry, s));
    up.on('message', (reply) => {
      s.last = Date.now();
      if (!s.confirmed) {
        s.confirmed = true;
        this.log('route', `${ip}:${rinfo.port} via udp :${entry.port} -> ${route.name} (${bHost}:${bPort})${s.proxied ? ' bedrock +proxy' : ''}`);
      }
      this.stats.udpOut += 1;
      entry.socket.send(reply, rinfo.port, rinfo.address);
    });
    // connect() so only the backend's replies are accepted on this socket
    up.connect(bPort, bHost, (e) => {
      if (e || s.ended) return this._end(entry, s);
      s.ready = true;
      for (const m of s.pending) up.send(m, () => {});
      s.pending = [];
    });
  }

  _end(entry, s) {
    if (s.ended) return;
    s.ended = true;
    entry.sessions.delete(s.key);
    try {
      s.up.close();
    } catch {
      /* closed */
    }
    const n = (this.perIp.get(s.ip) || 1) - 1;
    if (n <= 0) this.perIp.delete(s.ip);
    else this.perIp.set(s.ip, n);
    this.sessionCount -= 1;
    this.stats.udpSessions = this.sessionCount;
  }

  _sweep() {
    const now = Date.now();
    for (const entry of this.listeners.values()) {
      for (const s of entry.sessions.values()) {
        let limit = s.confirmed ? this.opts.udpIdleMs : this.opts.udpUnconfirmedMs;
        if (s.proxied) limit = Math.min(limit, this.opts.udpProxiedIdleMs);
        if (now - s.last > limit) this._end(entry, s);
      }
    }
  }

  /** Compact listener status: runs of listening ports become one entry. */
  ports() {
    const out = [];
    let errors = 0;
    for (const e of [...this.listeners.values()].sort((a, b) => a.port - b.port)) {
      if (e.state === 'listening') {
        const last = out[out.length - 1];
        if (last && last.state === 'listening' && last.to === e.port - 1) {
          last.to = e.port;
          last.count += 1;
          continue;
        }
        out.push({ port: e.port, to: e.port, count: 1, state: 'listening', error: null });
        continue;
      }
      if (e.state === 'error' && ++errors > 200) continue;
      out.push({ port: e.port, to: e.port, count: 1, state: e.state, error: e.error });
    }
    return out;
  }

  totals() {
    const t = { listening: 0, error: 0, opening: 0 };
    for (const e of this.listeners.values()) t[e.state] = (t[e.state] || 0) + 1;
    return t;
  }

  close() {
    clearInterval(this.sweeper);
    clearInterval(this._retry);
    for (const entry of this.listeners.values()) {
      for (const s of entry.sessions.values()) this._end(entry, s);
      try {
        entry.socket.close();
      } catch {
        /* closed */
      }
    }
    this.listeners.clear();
  }
}

module.exports = { UdpRelay, UDP_DEFAULTS, isBedrock };
