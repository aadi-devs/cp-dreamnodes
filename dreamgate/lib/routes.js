'use strict';
// Route table. A route matches a player by any combination of:
//   ip    – the front-VPS IP the player connected to   (optional)
//   port  – the front-VPS port the player connected to: 25570, or a range "25500-40000" (optional)
//   host  – the domain typed in Minecraft, "*.x" wildcards allowed (optional)
// At least one must be set. The most specific matching route wins:
//   single port (+16) > ip (+8) > exact host (+4) > wildcard host (+2) > port range (+1) > any (0)
// So an exact port route beats everything, a domain route beats a port range, and a port
// range catches everything else on its ports.
//
// backend: "ip:port", or just "ip" (or "ip:*") = the SAME port the player joined on.
//   { "port": "25500-40000", "backend": "34.131.69.55" }  -> :25585 goes to 34.131.69.55:25585
//
// mode: "minecraft" (default) — only Minecraft Java connections; others are dropped.
//       "any" — Minecraft connections are handled as above (kick messages, PROXY header,
//       domain routing), and anything else (web maps, Votifier, plugin APIs…) is forwarded
//       as plain TCP. Hostless routes only (other protocols carry no Minecraft domain).
//
// udpProxyProtocol: true — send Bedrock players' real IP to Geyser (PROXY v2 on UDP).
// udp: true — also forward UDP on the route's ports (Bedrock/Geyser, Simple Voice Chat).
//       UDP has no domain and DreamGate can't see which front IP it arrived on, so UDP
//       routes match by port (or range) only.
//
// Loaded from a JSON file and hot-reloaded when it changes — no restart needed.

const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');

const MAX_RANGE = 20000; // ports in one route
const MAX_LISTEN = 30000; // ports the gateway will open in total

/** "ip:port" -> {host, port}; "ip" / "ip:*" -> {host, port: null} (same port as joined). */
function parseBackend(s) {
  const str = String(s || '').trim();
  let m = str.match(/^\[?([0-9a-fA-F:.]+?)\]?:(\d{1,5}|\*)$/);
  if (!m && /^[0-9.]+$/.test(str)) m = [str, str, '*']; // bare IPv4
  if (!m && /^\[[0-9a-fA-F:]+\]$/.test(str)) m = [str, str.slice(1, -1), '*']; // bare [IPv6]
  if (!m) return null;
  if (!require('net').isIP(m[1])) return null;
  if (m[2] === '*') return { host: m[1], port: null };
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return null;
  return { host: m[1], port };
}

function normHost(h) {
  const s = String(h || '').replace(/\.$/, '').trim().toLowerCase();
  return s === '*' ? '' : s; // "*" alone means "any domain"
}

function normIp(ip) {
  const s = String(ip || '').trim().toLowerCase();
  return s.startsWith('::ffff:') ? s.slice(7) : s;
}

/** 25570 | "25570" | "25500-40000" -> {from,to}; empty -> null; invalid -> NaN. */
function normPorts(p) {
  if (p === undefined || p === null || p === '' || p === '*') return null;
  const m = String(p).trim().match(/^(\d{1,5})(?:\s*[-–:]\s*(\d{1,5}))?$/);
  if (!m) return NaN;
  const from = Number(m[1]);
  const to = m[2] ? Number(m[2]) : from;
  if (from < 1 || to > 65535 || from > to || to - from + 1 > MAX_RANGE) return NaN;
  return { from, to };
}
const portText = (pr) => (!pr ? '' : pr.from === pr.to ? String(pr.from) : `${pr.from}-${pr.to}`);
/** Kept for callers that want a single port: number, null, or NaN. */
function normPort(p) {
  const pr = normPorts(p);
  if (pr === null || Number.isNaN(pr)) return pr;
  return pr.from === pr.to ? pr.from : NaN;
}

/** Identity of a route: two routes with the same key replace each other. */
function routeKey(r) {
  const pr = normPorts(r.port);
  return `${normIp(r.ip) || '*'}|${(pr && !Number.isNaN(pr) && portText(pr)) || '*'}|${normHost(r.host) || '*'}`;
}

/** Human label for where a route listens, e.g. "2.27.157.201:25570 survival.x". */
function describeMatch(r) {
  const pr = r.ports || normPorts(r.port);
  const pt = pr && !Number.isNaN(pr) ? portText(pr) : '';
  const where = pt ? `${r.ip || '*'}:${pt}` : r.ip ? `${r.ip}:*` : '';
  return [where, r.host].filter(Boolean).join(' ') || '(any)';
}

/** [25500,25501,25502,25600] -> "25500-25502, 25600" */
function compressPorts(list) {
  const s = [...list].sort((a, b) => a - b);
  const out = [];
  for (let i = 0; i < s.length; i++) {
    let j = i;
    while (j + 1 < s.length && s[j + 1] === s[j] + 1) j++;
    out.push(i === j ? String(s[i]) : `${s[i]}-${s[j]}`);
    i = j;
  }
  return out.join(', ');
}

class RouteTable extends EventEmitter {
  constructor(file) {
    super();
    this.file = path.resolve(file);
    this.routes = []; // normalised routes
    this.default = null;
    this.raw = { routes: [] };
    this.load();
    this._watch();
  }

  load() {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') {
        data = { routes: [] };
        this.save(data);
      } else {
        this.emit('error', new Error(`routes.json is invalid: ${e.message}`));
        return;
      }
    }
    const routes = [];
    const list = Array.isArray(data.routes) ? data.routes : [];
    for (const r of list) {
      const backend = parseBackend(r.backend);
      const host = normHost(r.host);
      const ip = normIp(r.ip);
      const ports = normPorts(r.port);
      const mode = r.mode === 'any' ? 'any' : 'minecraft';
      const label = r.name || host || describeMatch({ ip, ports: Number.isNaN(ports) ? null : ports });
      if (!backend) {
        this.emit('warn', `route "${label}" has a bad backend "${r.backend}" — skipped`);
        continue;
      }
      if (Number.isNaN(ports)) {
        this.emit('warn', `route "${label}" has a bad port "${r.port}" — skipped`);
        continue;
      }
      if (!host && !ip && !ports) {
        this.emit('warn', `route "${label}" has no host, ip or port to match — skipped`);
        continue;
      }
      if (mode === 'any' && host) {
        this.emit('warn', `route "${label}" is mode "any" but matches a domain — only Minecraft carries a domain; skipped`);
        continue;
      }
      const udp = Boolean(r.udp);
      if (udp && (!ports || host || ip)) {
        this.emit('warn', `route "${label}" forwards UDP but has ${!ports ? 'no port' : host ? 'a domain' : 'a front IP'} — UDP routes match by port only; UDP is off for it`);
      }
      const isRange = ports && ports.to > ports.from;
      const route = {
        name: label,
        host,
        ip,
        ports,
        port: ports && !isRange ? ports.from : null, // single port (kept for older callers)
        backend,
        proxyProtocol: Boolean(r.proxyProtocol),
        mode,
        udp: udp && Boolean(ports) && !host && !ip,
      };
      route.udpProxyProtocol = route.udp && Boolean(r.udpProxyProtocol);
      route.wildSuffix = host.startsWith('*.') ? host.slice(1) : null; // "*.x" -> ".x"
      route.score = (ports ? (isRange ? 1 : 16) : 0) + (ip ? 8 : 0) + (host ? (route.wildSuffix ? 2 : 4) : 0);
      routes.push(route);
    }
    // most specific first; among wildcards the longer suffix first; among ranges the narrower first
    const width = (r) => (r.ports ? r.ports.to - r.ports.from : 65535);
    routes.sort((a, b) => b.score - a.score || (b.wildSuffix || '').length - (a.wildSuffix || '').length || width(a) - width(b));

    // default backend: a host naming one of the routes, or a literal ip:port
    let def = null;
    if (data.default) {
      def = routes.find((r) => r.host && r.host === normHost(data.default)) || null;
      if (!def) {
        const b = parseBackend(data.default);
        if (b && b.port) def = { name: 'default', host: '', ip: '', ports: null, port: null, backend: b, proxyProtocol: Boolean(data.defaultProxyProtocol), mode: 'minecraft' };
      }
    }
    this.routes = routes;
    this.default = def;
    this.raw = { ...data, routes: list };
    const ports = this.listenPorts();
    this.emit('reload', { count: routes.length, hasDefault: Boolean(def), ports: ports.length });
  }

  _watch() {
    let timer = null;
    try {
      fs.watch(this.file, () => {
        clearTimeout(timer);
        timer = setTimeout(() => this.load(), 200); // debounce editor saves
      });
    } catch {
      /* watch unsupported; load() still happens on demand */
    }
  }

  /**
   * Find the route for a player.
   * @param hostname   domain from the handshake ('' for legacy pings / non-Minecraft)
   * @param listenPort front port the player connected to (optional)
   * @param listenIp   front IP the player connected to (optional)
   * @param opts.hostless  only consider routes that don't match a domain (for raw TCP)
   */
  lookup(hostname, listenPort, listenIp, opts = {}) {
    const h = normHost(hostname);
    const ip = normIp(listenIp);
    for (const r of this.routes) {
      if (r.ports && !(listenPort >= r.ports.from && listenPort <= r.ports.to)) continue;
      if (r.ip && r.ip !== ip) continue;
      if (r.host) {
        if (opts.hostless) continue;
        if (r.wildSuffix) {
          if (!h.endsWith(r.wildSuffix)) continue;
        } else if (r.host !== h) continue;
      }
      return r;
    }
    return opts.hostless ? null : this.default;
  }

  /** The route for UDP arriving on a front port: port routes with udp on, exact port before range. */
  lookupUdp(listenPort) {
    for (const r of this.routes) {
      if (r.udp && listenPort >= r.ports.from && listenPort <= r.ports.to) return r;
    }
    return null;
  }

  /** UDP ports to listen on (ranges expanded, capped). */
  udpPorts() {
    const set = new Set();
    for (const r of this.routes) {
      if (!r.udp) continue;
      for (let p = r.ports.from; p <= r.ports.to && set.size < MAX_LISTEN; p++) set.add(p);
    }
    return [...set].sort((a, b) => a - b);
  }

  /** Every port routes ask the gateway to listen on (ranges expanded, capped). */
  listenPorts() {
    const set = new Set();
    for (const r of this.routes) {
      if (!r.ports) continue;
      for (let p = r.ports.from; p <= r.ports.to && set.size < MAX_LISTEN; p++) set.add(p);
    }
    if (set.size >= MAX_LISTEN) this.emit('warn', `routes ask for more than ${MAX_LISTEN} ports — only the first ${MAX_LISTEN} are opened`);
    return [...set].sort((a, b) => a - b);
  }

  list() {
    return this.routes;
  }

  save(data) {
    fs.writeFileSync(this.file, JSON.stringify(data || this.raw, null, 2), { mode: 0o600 });
  }
}

module.exports = {
  RouteTable,
  parseBackend,
  normHost,
  normIp,
  normPort,
  normPorts,
  portText,
  routeKey,
  describeMatch,
  compressPorts,
  MAX_RANGE,
  MAX_LISTEN,
};
