'use strict';
// Reading and fixing the real-IP settings in a server's config files, without a YAML
// library: a small indentation-aware scanner that changes only the one value it targets,
// so comments and formatting in the customer's file stay exactly as they were.
//
// The rule it enforces (the "golden rule" from the setup guide): whatever the DreamGate
// route sends, the server behind it must expect.
//   Java real IP on  → Paper proxies.proxy-protocol: true  /  Velocity haproxy-protocol = true
//   Bedrock real IP  → Geyser trusts the shield's PROXY header (whitelisted IPs)

const ROLES = {
  direct: 'Paper / Spigot — players join it directly',
  velocity: 'Velocity proxy — players join it directly',
  'backend-local': 'Backend behind a Velocity on DreamNodes',
  'backend-remote': 'Backend behind a Velocity hosted elsewhere',
};

const KEY_RE = /^(\s*)([A-Za-z0-9_.-]+):(?:\s+(.*?))?\s*$/;

function splitComment(v) {
  // value without a trailing  # comment  (quotes kept simple: config values here have no #)
  const m = String(v || '').match(/^(.*?)(\s+#.*)?$/);
  return { value: (m ? m[1] : '').trim(), comment: m && m[2] ? m[2] : '' };
}

/** Find the line of a key path like ['proxies','proxy-protocol']. -> { index, indent, value, comment } | null */
function yamlFind(text, path) {
  const lines = String(text).split('\n');
  const stack = []; // { indent, key }
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*(#|$)/.test(line) || /^\s*-/.test(line)) continue;
    const m = line.match(KEY_RE);
    if (!m) continue;
    const indent = m[1].length;
    while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();
    const keys = stack.map((s) => s.key).concat(m[2]);
    const { value, comment } = splitComment(m[3]);
    if (keys.length === path.length && keys.every((k, j) => k === path[j])) return { index: i, indent, value, comment };
    if (!value) stack.push({ indent, key: m[2] });
  }
  return null;
}

function yamlBool(text, path) {
  const f = yamlFind(text, path);
  if (!f) return null;
  if (/^(true|yes|on)$/i.test(f.value)) return true;
  if (/^(false|no|off)$/i.test(f.value)) return false;
  return null;
}

/** Set a scalar (or a flow list given as a string) on an existing key; drops a block list under it. */
function yamlSet(text, path, newValue) {
  const lines = String(text).split('\n');
  const f = yamlFind(text, path);
  if (!f) return null;
  const key = path[path.length - 1];
  lines[f.index] = `${' '.repeat(f.indent)}${key}: ${newValue}${f.comment}`;
  // a block list under the key ("- item" lines indented deeper) is replaced by the new value
  let j = f.index + 1;
  while (j < lines.length && /^\s*-\s/.test(lines[j]) && lines[j].match(/^\s*/)[0].length >= f.indent) lines.splice(j, 1);
  return lines.join('\n');
}

/** Read a list value: flow [ "a", "b" ] or block "- a" lines. */
function yamlList(text, path) {
  const f = yamlFind(text, path);
  if (!f) return null;
  if (f.value.startsWith('[')) {
    return f.value
      .replace(/^\[|\]$/g, '')
      .split(',')
      .map((s) => s.trim().replace(/^['"]|['"]$/g, ''))
      .filter(Boolean);
  }
  const lines = String(text).split('\n');
  const out = [];
  for (let j = f.index + 1; j < lines.length; j++) {
    const m = lines[j].match(/^\s*-\s+['"]?([^'"\s#]+)['"]?/);
    if (!m) break;
    out.push(m[1]);
  }
  return out;
}

const flowList = (items) => `[ ${items.map((x) => `"${x}"`).join(', ')} ]`;

// ---------------------------------------------------------------------------
// Velocity (velocity.toml): haproxy-protocol = true|false
// ---------------------------------------------------------------------------
function tomlBool(text, key) {
  const m = String(text).match(new RegExp(`^\\s*${key}\\s*=\\s*(true|false)`, 'm'));
  return m ? m[1] === 'true' : null;
}
function tomlSetBool(text, key, val) {
  const re = new RegExp(`^(\\s*${key}\\s*=\\s*)(true|false)`, 'm');
  if (!re.test(text)) return null;
  return String(text).replace(re, `$1${val ? 'true' : 'false'}`);
}

// ---------------------------------------------------------------------------
// Geyser (plugins/Geyser-*/config.yml), two config generations:
//   new:  advanced.bedrock.use-haproxy-protocol + advanced.bedrock.haproxy-protocol-whitelisted-ips
//   old:  bedrock.enable-proxy-protocol + bedrock.proxy-protocol-whitelisted-ips (often commented out)
// ---------------------------------------------------------------------------
function geyserRead(text) {
  const newWl = yamlList(text, ['advanced', 'bedrock', 'haproxy-protocol-whitelisted-ips']);
  const newOn = yamlBool(text, ['advanced', 'bedrock', 'use-haproxy-protocol']);
  if (newWl !== null || newOn !== null) {
    return { format: 'new', enabled: newOn === null ? (newWl || []).length > 0 : newOn && (newWl || []).length > 0, whitelist: newWl || [] };
  }
  const oldOn = yamlBool(text, ['bedrock', 'enable-proxy-protocol']);
  if (oldOn !== null) {
    const wl = yamlList(text, ['bedrock', 'proxy-protocol-whitelisted-ips']);
    return { format: 'old', enabled: oldOn, whitelist: wl || [] };
  }
  return { format: 'unknown', enabled: null, whitelist: [] };
}

/** -> new text, or null if this Geyser config can't be changed safely. */
function geyserSet(text, on, shieldIps) {
  const cur = geyserRead(text);
  if (cur.format === 'new') {
    let t = text;
    if (yamlFind(t, ['advanced', 'bedrock', 'use-haproxy-protocol'])) t = yamlSet(t, ['advanced', 'bedrock', 'use-haproxy-protocol'], on ? 'true' : 'false');
    if (yamlFind(t, ['advanced', 'bedrock', 'haproxy-protocol-whitelisted-ips'])) {
      t = yamlSet(t, ['advanced', 'bedrock', 'haproxy-protocol-whitelisted-ips'], on ? flowList(shieldIps) : '[]');
    } else if (on) return null;
    return t;
  }
  if (cur.format === 'old') {
    let t = yamlSet(text, ['bedrock', 'enable-proxy-protocol'], on ? 'true' : 'false');
    if (yamlFind(t, ['bedrock', 'proxy-protocol-whitelisted-ips'])) {
      t = yamlSet(t, ['bedrock', 'proxy-protocol-whitelisted-ips'], flowList(on ? shieldIps : []));
    } else if (on) {
      // usually shipped commented out: "#proxy-protocol-whitelisted-ips: [ ... ]" — uncomment it
      const lines = t.split('\n');
      const i = lines.findIndex((l) => /^\s*#\s*proxy-protocol-whitelisted-ips\s*:/.test(l));
      const at = yamlFind(t, ['bedrock', 'enable-proxy-protocol']);
      if (i >= 0) lines[i] = `${lines[i].match(/^\s*/)[0]}proxy-protocol-whitelisted-ips: ${flowList(shieldIps)}`;
      else lines.splice(at.index + 1, 0, `${' '.repeat(at.indent)}proxy-protocol-whitelisted-ips: ${flowList(shieldIps)}`);
      t = lines.join('\n');
    }
    return t;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Detect what a server is from its file list, then compare with what the route sends.
// ---------------------------------------------------------------------------
/**
 * files: { root: [names], config: [names] | null, plugins: [names] | null }
 * -> { software, paths: { main, legacy, spigot, velocity, geyser } }
 */
function detect(files) {
  const has = (list, n) => (list || []).includes(n);
  const paths = {};
  let software = 'unknown';
  if (has(files.root, 'velocity.toml')) {
    software = 'velocity';
    paths.velocity = '/velocity.toml';
  } else if (has(files.config, 'paper-global.yml')) {
    software = 'paper';
    paths.main = '/config/paper-global.yml';
  } else if (has(files.root, 'paper.yml')) {
    software = 'paper-legacy';
    paths.legacy = '/paper.yml';
  } else if (has(files.root, 'spigot.yml') || has(files.root, 'server.properties')) {
    software = 'spigot';
  } else if (!has(files.root, 'config.yml') || !has(files.root, 'modules.yml')) {
    software = 'other'; // no Minecraft files: a Discord bot, web app, database…
  }
  if (has(files.root, 'server.properties')) paths.props = '/server.properties';
  if (has(files.root, 'spigot.yml')) paths.spigot = '/spigot.yml';
  const g = (files.plugins || []).find((n) => /^Geyser-(Spigot|Velocity|BungeeCord|Paper)$/i.test(n));
  if (g) paths.geyser = `/plugins/${g}/config.yml`;
  return { software, paths };
}

/** Guess the role from the software and its forwarding settings. */
function guessRole(software, contents) {
  if (software === 'velocity') return 'velocity';
  const fwd =
    (contents.main && yamlBool(contents.main, ['proxies', 'velocity', 'enabled'])) ||
    (contents.legacy && (yamlBool(contents.legacy, ['settings', 'velocity-support', 'enabled']) || yamlBool(contents.legacy, ['settings', 'bungee-online-mode']) === false)) ||
    (contents.spigot && yamlBool(contents.spigot, ['settings', 'bungeecord']));
  return fwd ? 'backend-local' : 'direct';
}

/** What the server's own setting should be, given its role and the route's Java real IP. */
function expectedJava(role, javaRealIp) {
  if (role === 'backend-local') return false; // its Velocity connects inside the node, no PROXY header
  return Boolean(javaRealIp);
}

/**
 * Compare a server's files with what DreamGate sends to it.
 * contents: { main, legacy, spigot, velocity, geyser } texts (null when absent)
 * want: { javaRealIp, bedrockRealIp, shieldIps }
 * -> { software, role, java: {file, current, expected, fixable}, bedrock: {...} | null, ok, problems[] }
 */
function analyse(software, paths, contents, role, want) {
  const problems = [];
  if (want.conflict) problems.push(want.conflict);
  let java = null;
  const expected = expectedJava(role, want.javaRealIp);
  if (software === 'velocity') {
    const cur = contents.velocity ? tomlBool(contents.velocity, 'haproxy-protocol') : null;
    java = { file: paths.velocity, setting: 'haproxy-protocol', current: cur, expected, fixable: cur !== null };
  } else if (software === 'paper') {
    const cur = contents.main ? yamlBool(contents.main, ['proxies', 'proxy-protocol']) : null;
    java = { file: paths.main, setting: 'proxies.proxy-protocol', current: cur, expected, fixable: cur !== null };
  } else if (software === 'paper-legacy') {
    const cur = contents.legacy ? yamlBool(contents.legacy, ['settings', 'proxy-protocol']) : null;
    java = { file: paths.legacy, setting: 'settings.proxy-protocol', current: cur, expected, fixable: cur !== null };
  } else if (software === 'other') {
    return { software, role, java: null, bedrock: null, ok: true, problems: [], note: 'No Minecraft files here (a bot or app, or a server that was never started): nothing to check.' };
  } else {
    java = { file: null, setting: null, current: null, expected, fixable: false };
    if (expected) problems.push('This server has no Paper/Velocity real-IP setting (plain Spigot or vanilla can’t read the PROXY header). Turn Java real IP off for it, or switch it to Paper.');
    else if (software === 'unknown') problems.push('Couldn’t tell what software this is (start it once so its config files exist).');
  }
  // switching a remote-Velocity backend to the shield cuts its Velocity off until the customer
  // repoints it: that needs them, so it's never a one-click fix
  if (java.file && role === 'backend-remote' && java.expected && java.current === false) java.fixable = false;
  if (java.file && java.current === null) problems.push(`Couldn’t find ${java.setting} in ${java.file} — start the server once so the file is complete.`);
  else if (java.file && java.current !== java.expected) {
    problems.push(
      java.expected
        ? role === 'backend-remote'
          ? `${java.setting} is false, but the gateway sends a PROXY header, so anything coming through the shield is refused. Its Velocity must be connecting to the node directly: this server is NOT protected. To protect it, the customer points their Velocity at the shield address and you then set this to true (changing it first would cut their Velocity off).`
          : `${java.setting} is false but the gateway sends the real IP: players joining through the shield get “End of stream”. If it works anyway, players reach it some other way and it is NOT protected.`
        : `${java.setting} is true but nothing sends a PROXY header here: ${role === 'backend-local' ? 'its Velocity can’t connect' : 'players get “End of stream”'}.`
    );
  }

  let bedrock = null;
  if (paths.geyser) {
    const g = contents.geyser ? geyserRead(contents.geyser) : { format: 'unknown', enabled: null, whitelist: [] };
    const wantOn = Boolean(want.bedrockRealIp);
    const trusted = g.enabled && want.shieldIps.every((ip) => g.whitelist.includes(ip));
    bedrock = { file: paths.geyser, format: g.format, current: g.enabled ? (trusted ? true : 'partial') : false, expected: wantOn, fixable: g.format !== 'unknown' };
    if (g.format === 'unknown') {
      if (wantOn) problems.push('Bedrock real IP is on, but this Geyser config wasn’t recognised — set it by hand (Setup guide, Bedrock section).');
    } else if (wantOn && !trusted) problems.push('Bedrock real IP is on but Geyser doesn’t trust the shield yet: Bedrock players can’t join.');
    else if (!wantOn && g.enabled) problems.push('Geyser expects a PROXY header but Bedrock real IP is off: Bedrock players can’t join.');
  } else if (want.bedrockRealIp) {
    bedrock = null; // no Geyser: nothing listens for Bedrock, nothing to fix
  }
  return { software, role, java, bedrock, ok: problems.length === 0, problems };
}

/** Make the edits analyse() asked for. -> { files: { path: newText }, changed: [descriptions], skipped: [reasons] } */
function plan(report, contents, want) {
  const out = { files: {}, changed: [], skipped: [] };
  const j = report.java;
  if (j && j.file && j.fixable && j.current !== null && j.current !== j.expected) {
    let t = null;
    if (report.software === 'velocity') t = tomlSetBool(contents.velocity, 'haproxy-protocol', j.expected);
    else if (report.software === 'paper') t = yamlSet(contents.main, ['proxies', 'proxy-protocol'], String(j.expected));
    else if (report.software === 'paper-legacy') t = yamlSet(contents.legacy, ['settings', 'proxy-protocol'], String(j.expected));
    if (t) {
      out.files[j.file] = t;
      out.changed.push(`${j.file}: ${j.setting} → ${j.expected}`);
    } else out.skipped.push(`${j.file}: couldn’t change ${j.setting}`);
  }
  const b = report.bedrock;
  if (b && b.fixable && b.current !== b.expected) {
    const t = geyserSet(contents.geyser, b.expected, want.shieldIps);
    if (t) {
      out.files[b.file] = t;
      out.changed.push(`${b.file}: Bedrock PROXY protocol ${b.expected ? `on, trusting ${want.shieldIps.join(', ')}` : 'off'}`);
    } else out.skipped.push(`${b.file}: this Geyser config can’t be changed automatically`);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Velocity + Paper network: modern forwarding between a Velocity and its backends
// ---------------------------------------------------------------------------
function tomlString(text, key) {
  const m = String(text).match(new RegExp(`^\\s*${key}\\s*=\\s*"([^"]*)"`, 'm'));
  return m ? m[1] : null;
}
function tomlSetString(text, key, val) {
  const re = new RegExp(`^(\\s*${key}\\s*=\\s*)"[^"]*"`, 'm');
  if (!re.test(text)) return null;
  return String(text).replace(re, `$1"${val}"`);
}
/** [servers] entries of velocity.toml -> [{ name, host, port }] */
function velocityServers(text) {
  const out = [];
  let inServers = false;
  for (const line of String(text).split('\n')) {
    const sec = line.match(/^\s*\[([^\]]+)\]/);
    if (sec) {
      inServers = sec[1].trim() === 'servers';
      continue;
    }
    if (!inServers) continue;
    const m = line.match(/^\s*"?([A-Za-z0-9_.-]+)"?\s*=\s*"([^"]+)"/);
    if (m && m[1] !== 'try') {
      const hp = m[2].match(/^(.*):(\d+)$/);
      out.push({ name: m[1], host: hp ? hp[1] : m[2], port: hp ? Number(hp[2]) : 25565 });
    }
  }
  return out;
}
function propsGet(text, key) {
  const m = String(text || '').match(new RegExp(`^${key}=(.*)$`, 'm'));
  return m ? m[1].trim() : null;
}
function propsSet(text, key, val) {
  const re = new RegExp(`^${key}=.*$`, 'm');
  return re.test(text) ? String(text).replace(re, `${key}=${val}`) : `${String(text).replace(/\n?$/, '\n')}${key}=${val}\n`;
}

/**
 * What a Velocity + Paper network needs, as edits per server.
 * proxy: { name, contents: { velocity, secretFile } }, backends: [{ name, software, contents: { main, legacy, props } , ports }]
 * -> { proxy: { changes[], files{} }, backends: [{ changes[], files{}, skipped[] }], problems[], secret }
 */
function planNetwork(proxy, backends) {
  const problems = [];
  const v = proxy.contents.velocity || '';
  const inlineSecret = tomlString(v, 'forwarding-secret');
  const secret = (proxy.contents.secretFile || inlineSecret || '').trim();
  if (!secret) problems.push(`${proxy.name}: no forwarding secret yet — start the Velocity server once so it creates forwarding.secret.`);
  const out = { secret: secret ? `${secret.slice(0, 3)}…` : null, problems, proxy: { changes: [], files: {} }, backends: [] };

  const mode = tomlString(v, 'player-info-forwarding-mode');
  if (mode === null) problems.push(`${proxy.name}: player-info-forwarding-mode not found in velocity.toml.`);
  else if (mode.toLowerCase() !== 'modern') {
    out.proxy.files['/velocity.toml'] = tomlSetString(v, 'player-info-forwarding-mode', 'modern');
    out.proxy.changes.push(`velocity.toml: player-info-forwarding-mode "${mode}" → "modern"`);
  }
  const listed = velocityServers(v);

  for (const b of backends) {
    const res = { name: b.name, changes: [], files: {}, skipped: [], missingInProxy: false };
    res.missingInProxy = !b.ports.some((p) => listed.some((x) => x.port === p));
    if (b.software === 'paper' && b.contents.main) {
      let t = b.contents.main;
      const set = (path, val, label) => {
        const cur = yamlFind(t, path);
        if (!cur) return res.skipped.push(`paper-global.yml: ${path.join('.')} not found`);
        if (cur.value.replace(/^['"]|['"]$/g, '') === String(val).replace(/^['"]|['"]$/g, '')) return;
        t = yamlSet(t, path, val);
        res.changes.push(`paper-global.yml: ${label}`);
      };
      set(['proxies', 'velocity', 'enabled'], 'true', 'velocity.enabled → true');
      set(['proxies', 'velocity', 'online-mode'], 'true', 'velocity.online-mode → true');
      if (secret) set(['proxies', 'velocity', 'secret'], `'${secret}'`, 'velocity.secret → the Velocity secret');
      set(['proxies', 'proxy-protocol'], 'false', 'proxy-protocol → false (its Velocity connects directly)');
      if (t !== b.contents.main) res.files['/config/paper-global.yml'] = t;
    } else if (b.software === 'paper-legacy' && b.contents.legacy) {
      let t = b.contents.legacy;
      const set = (path, val, label) => {
        const cur = yamlFind(t, path);
        if (!cur) return res.skipped.push(`paper.yml: ${path.join('.')} not found`);
        if (cur.value.replace(/^['"]|['"]$/g, '') === String(val).replace(/^['"]|['"]$/g, '')) return;
        t = yamlSet(t, path, val);
        res.changes.push(`paper.yml: ${label}`);
      };
      set(['settings', 'velocity-support', 'enabled'], 'true', 'velocity-support.enabled → true');
      set(['settings', 'velocity-support', 'online-mode'], 'true', 'velocity-support.online-mode → true');
      if (secret) set(['settings', 'velocity-support', 'secret'], `'${secret}'`, 'velocity-support.secret → the Velocity secret');
      if (t !== b.contents.legacy) res.files['/paper.yml'] = t;
    } else {
      res.skipped.push(`${b.software === 'spigot' ? 'Spigot/vanilla can’t use Velocity modern forwarding' : 'not a Paper server'} — skipped`);
    }
    if (b.contents.props && propsGet(b.contents.props, 'online-mode') !== 'false' && /^paper/.test(b.software)) {
      res.files['/server.properties'] = propsSet(b.contents.props, 'online-mode', 'false');
      res.changes.push('server.properties: online-mode → false (Velocity checks accounts)');
    }
    out.backends.push(res);
  }
  return out;
}

module.exports = {
  tomlString,
  tomlSetString,
  velocityServers,
  propsGet,
  propsSet,
  planNetwork, ROLES, yamlFind, yamlBool, yamlSet, yamlList, tomlBool, tomlSetBool, geyserRead, geyserSet, detect, guessRole, expectedJava, analyse, plan };
