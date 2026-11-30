'use strict';
// Turns the output of scripts/wg-scan.sh into a report: WireGuard tunnels and their peers,
// what traffic is forwarded where (NAT rules), and clashes with what we are about to set up.

const MARK = 0xca6c; // fwmark/table 51820 — also what wg-quick uses for full tunnels

// ---- IPv4 helpers ----
function ipToInt(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
function parseCidr(c) {
  const [ip, bitsStr] = String(c).trim().split('/');
  const base = ipToInt(ip);
  if (base == null) return null;
  const bits = bitsStr == null ? 32 : Number(bitsStr);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return { start: (base & mask) >>> 0, end: ((base & mask) | (~mask >>> 0)) >>> 0, bits, text: `${ip}/${bits}` };
}
function cidrContains(c, ip) {
  const r = parseCidr(c);
  const n = ipToInt(ip);
  return r && n != null && n >= r.start && n <= r.end;
}
function cidrOverlap(a, b) {
  const x = parseCidr(a);
  const y = parseCidr(b);
  return x && y && x.start <= y.end && y.start <= x.end;
}

// ---- section parsing ----
function sections(out) {
  const s = {};
  let cur = null;
  for (const line of String(out).split('\n')) {
    const m = line.match(/^=== ([a-z]+) ===$/);
    if (m) {
      cur = m[1];
      s[cur] = [];
    } else if (cur) {
      s[cur].push(line);
    }
  }
  for (const k of Object.keys(s)) s[k] = s[k].filter((l) => l.trim() !== '');
  return s;
}

function parseConf(text) {
  const conf = { iface: {}, peers: [], managed: /Managed by DreamNodes Control/.test(text) };
  let cur = null;
  for (const raw of text.split('\n')) {
    const line = raw.replace(/#.*/, '').trim();
    if (!line) continue;
    if (/^\[interface\]$/i.test(line)) cur = conf.iface;
    else if (/^\[peer\]$/i.test(line)) {
      cur = {};
      conf.peers.push(cur);
    } else if (cur) {
      const m = line.match(/^([A-Za-z]+)\s*=\s*(.*)$/);
      if (m) cur[m[1].toLowerCase()] = m[2];
    }
  }
  conf.role = conf.managed ? (/^off$/i.test(conf.iface.table || '') ? 'node' : 'hub') : null;
  return conf;
}

function parseNatRule(line) {
  const r = { raw: line };
  const tok = line.split(/\s+/);
  let neg = false;
  for (let i = 0; i < tok.length; i++) {
    const t = tok[i];
    if (t === '!') {
      neg = true;
      continue;
    }
    const v = tok[i + 1];
    if (t === '-A') r.chain = v;
    else if (t === '-d') r.dst = neg ? `not ${v}` : v;
    else if (t === '-s') r.src = neg ? `not ${v}` : v;
    else if (t === '-p') r.proto = v;
    else if (t === '--dport' || t === '--dports') r.dport = v.replace(':', '-');
    else if (t === '-i') r.inIf = neg ? `not ${v}` : v;
    else if (t === '-o') r.outIf = neg ? `not ${v}` : v;
    else if (t === '-j') r.target = v;
    else if (t === '--to-destination') r.to = v;
    else if (t === '--to-source') r.toSource = v;
    neg = false;
  }
  return r;
}

/**
 * Build the report.
 * opts.role: 'hub' | 'node'
 * opts.listenPort, opts.subnet ('10.66.0.0/24')   — for hubs (and node subnet clash)
 * opts.hubEndpoint ('ip:port'), opts.hubPublicKey  — for nodes
 */
function analyze(out, opts = {}) {
  const s = sections(out);
  const meta = {};
  for (const l of s.meta || []) {
    const i = l.indexOf('=');
    if (i > 0) meta[l.slice(0, i)] = l.slice(i + 1);
  }
  const now = Number(meta.time) || Math.floor(Date.now() / 1000);

  // addresses per interface
  const addrs = {};
  for (const l of s.addr || []) {
    const [dev, cidr] = l.split(/\s+/);
    (addrs[dev] = addrs[dev] || []).push(cidr);
  }

  // configs
  const confs = {};
  for (const l of s.confs || []) {
    const [file, b64] = l.split(' ');
    try {
      confs[file.replace(/\.conf$/, '')] = parseConf(Buffer.from(b64 || '', 'base64').toString('utf8'));
    } catch {
      /* skip */
    }
  }

  const services = {};
  for (const l of s.services || []) {
    const [unit, active, sub] = l.split(/\s+/);
    const m = unit.match(/^wg-quick@(.+)\.service$/);
    if (m) services[m[1]] = `${active}/${sub}`;
  }

  // interfaces from kernel + dump
  const ifaces = {};
  const ensure = (name) =>
    (ifaces[name] = ifaces[name] || { name, up: false, listenPort: null, publicKey: null, fwmark: null, addresses: [], peers: [] });
  for (const name of s.links || []) ensure(name.trim()).up = true;
  for (const l of s.dump || []) {
    const f = l.split('\t');
    if (f.length === 5) {
      const it = ensure(f[0]);
      it.up = true;
      it.publicKey = f[2];
      it.listenPort = Number(f[3]) || null;
      it.fwmark = f[4] === 'off' ? null : f[4];
    } else if (f.length === 9) {
      const it = ensure(f[0]);
      const hs = Number(f[5]) || 0;
      it.peers.push({
        publicKey: f[1],
        endpoint: f[3] === '(none)' ? null : f[3],
        allowedIps: f[4] === '(none)' ? [] : f[4].split(','),
        lastHandshakeSecs: hs ? now - hs : null,
        online: hs ? now - hs < 180 : false,
        rx: Number(f[6]) || 0,
        tx: Number(f[7]) || 0,
        keepalive: f[8] === 'off' ? null : Number(f[8]),
      });
    }
  }
  // interfaces that only exist as config files (down)
  for (const [name, conf] of Object.entries(confs)) {
    const it = ensure(name);
    it.conf = conf;
    if (!it.up) {
      it.listenPort = Number(conf.iface.listenport) || null;
      it.peers = conf.peers.map((p) => ({
        publicKey: p.publickey,
        endpoint: p.endpoint || null,
        allowedIps: (p.allowedips || '').split(',').map((x) => x.trim()).filter(Boolean),
        lastHandshakeSecs: null,
        online: false,
        rx: 0,
        tx: 0,
      }));
    }
  }
  for (const it of Object.values(ifaces)) {
    it.addresses = addrs[it.name] || (it.conf && it.conf.iface.address ? it.conf.iface.address.split(',').map((x) => x.trim()) : []);
    it.service = services[it.name] || null;
    it.managed = Boolean(it.conf && it.conf.managed);
    it.role = it.conf ? it.conf.role : null;
    it.hasConfig = Boolean(it.conf);
    it.table = it.conf ? it.conf.iface.table || 'auto' : null;
    delete it.conf;
    for (const p of it.peers) p.publicKey = p.publicKey ? `${p.publicKey.slice(0, 10)}…` : '?';
  }

  // where does a destination IP go?
  const routeFor = (ip) => {
    for (const it of Object.values(ifaces)) {
      for (const p of it.peers) {
        if (p.allowedIps.some((c) => c !== '0.0.0.0/0' && cidrContains(c, ip))) {
          return { via: it.name, peer: p.publicKey, endpoint: p.endpoint, online: p.online };
        }
      }
      if (it.addresses.some((a) => cidrContains(a, ip))) return { via: it.name, peer: null, endpoint: null };
    }
    for (const [dev, list] of Object.entries(addrs)) if (list.some((a) => cidrContains(a, ip))) return { via: dev, local: true };
    return { via: 'internet' };
  };

  // NAT rules → forwards
  const forwards = [];
  const masquerade = [];
  for (const l of s.nat || []) {
    const r = parseNatRule(l);
    if (r.target === 'DNAT' && r.to) {
      const toIp = r.to.split(':')[0];
      forwards.push({
        chain: r.chain,
        publicIp: r.dst ? r.dst.replace(/\/32$/, '') : 'any IP',
        proto: r.proto || 'all',
        ports: r.dport || 'all',
        inIf: r.inIf || null,
        to: r.to,
        route: routeFor(toIp),
        managed: /^DN-/.test(r.chain || ''),
        raw: r.raw,
      });
    } else if (r.target === 'MASQUERADE' || r.target === 'SNAT') {
      masquerade.push({ chain: r.chain, outIf: r.outIf || null, src: r.src || null, toSource: r.toSource || null, raw: r.raw });
    }
  }
  const nftRules = (s.nft || []).map((l) => l.trim());

  const udpPorts = [...new Set((s.udp || []).map((a) => Number(a.split(':').pop())).filter(Boolean))].sort((a, b) => a - b);
  const rules = s.rules || [];

  // ---- clash checks ----
  const issues = [];
  const add = (level, text) => issues.push({ level, text });
  const list = Object.values(ifaces);
  const dntun = ifaces.dntun;
  const foreign = list.filter((i) => !(i.name === 'dntun' && i.managed));

  if (meta.uid !== '0') add('block', 'Not logged in as root — tunnels need root.');
  if (meta.wg_module === '0') add('warn', 'WireGuard kernel module not loaded yet (it is loaded during setup). On OpenVZ/LXC it may not exist at all.');
  if (foreign.length) {
    add('info', `Found ${foreign.length} other WireGuard tunnel${foreign.length > 1 ? 's' : ''}: ${foreign.map((i) => i.name).join(', ')}. They are left untouched.`);
  }

  if (dntun && !dntun.managed) add('block', 'An interface called “dntun” already exists and was not created by DreamNodes Control.');

  if (opts.role === 'hub') {
    if (dntun && dntun.managed && dntun.role === 'node') add('block', 'This server is already set up as a DreamNodes node. Remove it from its hub first.');
    if (dntun && dntun.managed && dntun.role === 'hub') add('warn', 'This server already has a DreamNodes hub config — it will be reused and rewritten.');
    for (const i of foreign) {
      if (opts.listenPort && i.listenPort === Number(opts.listenPort)) {
        add('block', `${i.name} already uses UDP ${i.listenPort}. Pick another WireGuard port (for example ${Number(opts.listenPort) + 1}).`);
      }
    }
    const wgPorts = new Set(list.map((i) => i.listenPort));
    if (opts.listenPort && udpPorts.includes(Number(opts.listenPort)) && !wgPorts.has(Number(opts.listenPort))) {
      add('block', `Another program is already listening on UDP ${opts.listenPort}. Pick another WireGuard port.`);
    }
  }

  if (opts.role === 'node') {
    if (dntun && dntun.managed && dntun.role === 'hub') add('block', 'This server is a DreamNodes hub — it can’t also be a node.');
    if (dntun && dntun.managed && dntun.role === 'node') {
      const ep = dntun.peers[0] && dntun.peers[0].endpoint;
      if (opts.hubEndpoint && ep && ep !== opts.hubEndpoint) {
        add('block', `This server is already connected to another hub (${ep}). Remove it there first.`);
      } else {
        add('warn', 'This server is already connected to this hub — its tunnel will be set up again.');
      }
    }
    for (const i of foreign) {
      const fw = i.fwmark ? Number(i.fwmark) : null;
      if (fw === MARK || (i.table === 'auto' && i.peers.some((p) => p.allowedIps.includes('0.0.0.0/0')))) {
        add('block', `${i.name} is a full-tunnel WireGuard (all traffic through it, routing table 51820). It would clash with the DreamNodes tunnel. Remove or change it first.`);
      }
    }
    if (rules.some((r) => /lookup 51820/.test(r) && !(dntun && dntun.managed))) {
      add('block', 'Routing table 51820 is already used by another setup on this server.');
    }
  }

  if (opts.subnet) {
    for (const [dev, list2] of Object.entries(addrs)) {
      if (dev === 'dntun' && dntun && dntun.managed) continue;
      for (const a of list2) {
        if (cidrOverlap(a, opts.subnet)) add('block', `${dev} already uses ${a}, which overlaps the tunnel network ${opts.subnet}. Choose another tunnel network.`);
      }
    }
  }

  const unmanagedForwards = forwards.filter((f) => !f.managed);
  if (unmanagedForwards.length) {
    add('info', `${unmanagedForwards.length} existing port forward${unmanagedForwards.length > 1 ? 's' : ''} found (listed below). They keep working.`);
  }
  if (!issues.some((i) => i.level === 'block')) add('ok', 'No clashes — safe to set up.');

  return {
    host: meta.hostname,
    os: meta.os,
    kernel: meta.kernel,
    wireguardTools: meta.wg_tools === '1',
    ipForward: meta.ip_forward === '1',
    firewall: meta.ufw || 'none',
    tunnels: list.sort((a, b) => a.name.localeCompare(b.name)),
    forwards,
    masquerade,
    nftRules,
    udpPorts,
    rules,
    issues,
    blocked: issues.some((i) => i.level === 'block'),
  };
}

module.exports = { analyze, sections, parseNatRule, cidrContains, cidrOverlap };
