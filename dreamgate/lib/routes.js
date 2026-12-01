'use strict';
// Route table. A route matches a player by any combination of:
//   ip    – the front-VPS IP the player connected to   (optional)
//   port  – the front-VPS port the player connected to (optional)
//   host  – the domain typed in Minecraft, "*.x" wildcards allowed (optional)
// At least one must be set. The most specific matching route wins:
//   port (+16) > ip (+8) > exact host (+4) > wildcard host (+2) > any host (0)
// so "2.27.157.201:25570 → server X" beats a domain-only route for the same player.
// Loaded from a JSON file and hot-reloaded when it changes — no restart needed.
//
// routes.json shape:
// {
//   "default": null,
//   "routes": [
//     { "name": "Survival", "host": "survival.dreamnodes.cloud", "backend": "34.131.69.55:25565", "proxyProtocol": true },
//     { "name": "Skyblock", "port": 25570, "backend": "34.131.69.55:25566", "proxyProtocol": true },
//     { "name": "VIP",      "ip": "2.27.157.202", "port": 25565, "backend": "34.131.69.55:25567" }
//   ]
// }

const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');

function parseBackend(s) {
  const m = String(s || '').trim().match(/^\[?([0-9a-fA-F:.]+)\]?:(\d{1,5})$/);
  if (!m) return null;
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

function normPort(p) {
  if (p === undefined || p === null || p === '' || p === '*') return null;
  const n = Number(p);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : NaN;
}

/** Identity of a route: two routes with the same key replace each other. */
function routeKey(r) {
  return `${normIp(r.ip) || '*'}|${normPort(r.port) || '*'}|${normHost(r.host) || '*'}`;
}

/** Human label for where a route listens, e.g. "2.27.157.201:25570 survival.x". */
function describeMatch(r) {
  const where = r.port ? `${r.ip || '*'}:${r.port}` : r.ip ? `${r.ip}:*` : '';
  return [where, r.host].filter(Boolean).join(' ') || '(any)';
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
      const port = normPort(r.port);
      const label = r.name || host || describeMatch({ ip, port });
      if (!backend) {
        this.emit('warn', `route "${label}" has a bad backend "${r.backend}" — skipped`);
        continue;
      }
      if (Number.isNaN(port)) {
        this.emit('warn', `route "${label}" has a bad port "${r.port}" — skipped`);
        continue;
      }
      if (!host && !ip && !port) {
        this.emit('warn', `route "${label}" has no host, ip or port to match — skipped`);
        continue;
      }
      const route = { name: label, host, ip, port, backend, proxyProtocol: Boolean(r.proxyProtocol) };
      route.wildSuffix = host.startsWith('*.') ? host.slice(1) : null; // "*.x" -> ".x"
      route.score = (port ? 16 : 0) + (ip ? 8 : 0) + (host ? (route.wildSuffix ? 2 : 4) : 0);
      routes.push(route);
    }
    // most specific first; among wildcards, the longer suffix first
    routes.sort((a, b) => b.score - a.score || (b.wildSuffix || '').length - (a.wildSuffix || '').length);

    // default backend: a host naming one of the routes, or a literal ip:port
    let def = null;
    if (data.default) {
      def = routes.find((r) => r.host && r.host === normHost(data.default)) || null;
      if (!def) {
        const b = parseBackend(data.default);
        if (b) def = { name: 'default', host: '', ip: '', port: null, backend: b, proxyProtocol: Boolean(data.defaultProxyProtocol) };
      }
    }
    this.routes = routes;
    this.default = def;
    this.raw = { ...data, routes: list };
    this.emit('reload', { count: routes.length, hasDefault: Boolean(def), ports: this.listenPorts() });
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
   * @param hostname   domain from the handshake ('' for legacy pings)
   * @param listenPort front port the player connected to (optional)
   * @param listenIp   front IP the player connected to (optional)
   */
  lookup(hostname, listenPort, listenIp) {
    const h = normHost(hostname);
    const ip = normIp(listenIp);
    for (const r of this.routes) {
      if (r.port && r.port !== listenPort) continue;
      if (r.ip && r.ip !== ip) continue;
      if (r.host) {
        if (r.wildSuffix) {
          if (!h.endsWith(r.wildSuffix)) continue;
        } else if (r.host !== h) continue;
      }
      return r;
    }
    return this.default;
  }

  /** Ports that routes ask the gateway to listen on. */
  listenPorts() {
    return [...new Set(this.routes.filter((r) => r.port).map((r) => r.port))].sort((a, b) => a - b);
  }

  list() {
    return this.routes;
  }

  save(data) {
    fs.writeFileSync(this.file, JSON.stringify(data || this.raw, null, 2), { mode: 0o600 });
  }
}

module.exports = { RouteTable, parseBackend, normHost, normIp, normPort, routeKey, describeMatch };
