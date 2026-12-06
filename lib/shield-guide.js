'use strict';
// The setup guide as a live checklist for one server. You pick the setup (nothing is guessed
// behind your back); each step shows what the file or route says now, what it needs, and an
// edit the panel can make for you, or the exact text to send the customer.

const cfg = require('./shield-config');

const SETUPS = {
  direct: { title: 'Plain Paper', text: 'Players join this server directly through the shield. No Velocity.' },
  'network-local': { title: 'Velocity + Paper, all on DreamNodes', text: 'The Velocity proxy and its Paper backends are all hosted here. Players join the proxy through the shield; the proxy connects to the backends inside the node.' },
  'network-remote': { title: 'Velocity elsewhere, Paper here', text: 'The customer’s Velocity runs on another host and connects to this Paper server through the shield.' },
  'proxy-only': { title: 'Velocity here, backends elsewhere', text: 'Only the Velocity proxy is hosted here. Its backends are on other hosts.' },
  other: { title: 'Not Minecraft', text: 'A Discord bot, web app or database. Nothing to set up for the shield.' },
};

const unq = (v) => (v == null ? v : String(v).replace(/^['"]|['"]$/g, ''));

/** Read the values the guide cares about from a server's files. */
function factsFromFiles(software, contents) {
  const f = { software };
  if (software === 'velocity' && contents.velocity) {
    const v = contents.velocity;
    const inline = cfg.tomlString(v, 'forwarding-secret');
    const secret = (inline || contents.secretFile || '').trim();
    f.velocity = {
      haproxy: cfg.tomlBool(v, 'haproxy-protocol'),
      mode: cfg.tomlString(v, 'player-info-forwarding-mode'),
      secretFileName: cfg.tomlString(v, 'forwarding-secret-file') || 'forwarding.secret',
      secret: secret || null,
      servers: cfg.velocityServers(v),
    };
  }
  const p = contents.main || contents.legacy;
  if (p) {
    const main = Boolean(contents.main);
    f.paper = {
      file: main ? '/config/paper-global.yml' : '/paper.yml',
      legacy: !main,
      proxyProtocol: main ? cfg.yamlBool(p, ['proxies', 'proxy-protocol']) : cfg.yamlBool(p, ['settings', 'proxy-protocol']),
      velEnabled: main ? cfg.yamlBool(p, ['proxies', 'velocity', 'enabled']) : cfg.yamlBool(p, ['settings', 'velocity-support', 'enabled']),
      velOnline: main ? cfg.yamlBool(p, ['proxies', 'velocity', 'online-mode']) : cfg.yamlBool(p, ['settings', 'velocity-support', 'online-mode']),
      velSecret: unq((cfg.yamlFind(p, main ? ['proxies', 'velocity', 'secret'] : ['settings', 'velocity-support', 'secret']) || {}).value) || '',
    };
  }
  if (contents.props) {
    f.props = { onlineMode: cfg.propsGet(contents.props, 'online-mode'), port: Number(cfg.propsGet(contents.props, 'server-port')) || null };
  }
  if (contents.geyser) {
    const g = cfg.geyserRead(contents.geyser);
    const port = cfg.yamlFind(contents.geyser, ['bedrock', 'port']);
    f.geyser = { format: g.format, enabled: g.enabled, whitelist: g.whitelist, port: port ? Number(unq(port.value)) || null : null };
  }
  return f;
}

/** Which setup fits best. Only a starting point: the choice is the user's. */
function suggestSetup(f, ownerHas) {
  if (f.software === 'other') return 'other';
  if (f.software === 'velocity') return ownerHas.paper ? 'network-local' : 'proxy-only';
  if (f.paper && f.paper.velEnabled) return ownerHas.velocity ? 'network-local' : 'network-remote';
  return 'direct';
}

const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 24) || 'server';
const mask = (s) => (s ? `${s.slice(0, 3)}${'•'.repeat(Math.max(0, Math.min(8, s.length - 3)))}` : '');
const yes = (b) => (b === true ? 'true' : b === false ? 'false' : 'not found');

/**
 * Build the checklist.
 * x = {
 *   setup, self: server, proxy: server|null, backends: [server], secret (customer's, network-remote),
 *   shieldIp, nodeAddress
 * }
 * server = { id, name, ports, port, join: [{host, ips, gateway}], route: { reached, javaRealIp, bedrockRealIp, udp, gateways, conflict }, facts }
 * step = { id, server, title, detail, status: ok|todo|manual|info, now, need, edit?, copy? }
 */
function buildSteps(x) {
  const steps = [];
  const add = (s) => steps.push(s);
  const shield = x.shieldIp || 'the shield IP';

  const routeStep = (sv, title) => {
    const r = sv.route;
    if (!r.reached) {
      return add({ id: `${sv.id}:route`, server: sv.id, title, status: 'todo', now: 'no gateway route reaches it', need: 'a route', detail: 'Protect its node (Nodes tab) or this server on its own (Settings).' });
    }
    if (r.conflict) return add({ id: `${sv.id}:route`, server: sv.id, title, status: 'todo', now: 'routes disagree', need: 'one real-IP setting', detail: r.conflict });
    add({ id: `${sv.id}:route`, server: sv.id, title, status: 'ok', now: `via ${r.gateways.join(', ')} · Java real IP ${r.javaRealIp ? 'on' : 'off'}${r.udp ? ` · UDP, Bedrock real IP ${r.bedrockRealIp ? 'on' : 'off'}` : ''}` });
  };
  const joinStep = (sv) => {
    const shown = sv.join || [];
    if (!shown.length) return add({ id: `${sv.id}:join`, server: sv.id, title: 'Customers are shown the shield address', status: 'manual', now: 'no IP alias set (shows 0.0.0.0 or a private IP)', need: shield, detail: `Set the allocation’s IP alias to ${shield} (Nodes → Settings → “Show the shield IP”, or Pterodactyl admin → node → allocations).` });
    const bad = shown.filter((j) => !j.gateway);
    if (!bad.length) return add({ id: `${sv.id}:join`, server: sv.id, title: 'Customers are shown the shield address', status: 'ok', now: shown.map((j) => `${j.host}${j.ips && j.ips[0] !== j.host ? ` → ${j.ips.join(', ')}` : ''}`).join(', ') });
    add({
      id: `${sv.id}:join`,
      server: sv.id,
      title: 'Customers are shown the shield address',
      status: 'todo',
      now: bad.map((j) => `${j.host} → ${j.ips ? j.ips.join(', ') : 'doesn’t resolve'}`).join(', '),
      need: shield,
      detail: `Players use this address, and it doesn’t lead to a gateway, so they skip the shield. Point ${bad.map((j) => j.host).join(', ')} at ${shield} in DNS (grey cloud), or change the IP alias.`,
    });
  };
  const paperProxyStep = (sv, want, why) => {
    const p = sv.facts.paper;
    if (!p) return;
    add({
      id: `${sv.id}:pp`,
      server: sv.id,
      title: `${p.legacy ? 'settings' : 'proxies'}.proxy-protocol = ${want}`,
      detail: why,
      status: p.proxyProtocol === null ? 'manual' : p.proxyProtocol === want ? 'ok' : 'todo',
      now: yes(p.proxyProtocol),
      need: String(want),
      edit: p.proxyProtocol === null ? null : { server: sv.id, file: p.file, kind: 'yaml', path: p.legacy ? ['settings', 'proxy-protocol'] : ['proxies', 'proxy-protocol'], value: String(want) },
    });
  };
  const paperForwarding = (sv, secret, secretLabel) => {
    const p = sv.facts.paper;
    if (!p) return add({ id: `${sv.id}:paper`, server: sv.id, title: 'Paper config found', status: 'manual', now: sv.facts.software, need: 'Paper', detail: 'Velocity modern forwarding needs Paper (or Purpur). Start the server once so its config files exist.' });
    const base = p.legacy ? ['settings', 'velocity-support'] : ['proxies', 'velocity'];
    add({ id: `${sv.id}:velon`, server: sv.id, title: `${base.join('.')}.enabled = true`, detail: 'Accept players forwarded by Velocity.', status: p.velEnabled === true ? 'ok' : p.velEnabled === null ? 'manual' : 'todo', now: yes(p.velEnabled), need: 'true', edit: p.velEnabled === null ? null : { server: sv.id, file: p.file, kind: 'yaml', path: [...base, 'enabled'], value: 'true' } });
    add({ id: `${sv.id}:velonline`, server: sv.id, title: `${base.join('.')}.online-mode = true`, detail: 'Velocity has already checked the account.', status: p.velOnline === true ? 'ok' : p.velOnline === null ? 'manual' : 'todo', now: yes(p.velOnline), need: 'true', edit: p.velOnline === null ? null : { server: sv.id, file: p.file, kind: 'yaml', path: [...base, 'online-mode'], value: 'true' } });
    if (secret) {
      const same = p.velSecret === secret;
      add({ id: `${sv.id}:secret`, server: sv.id, title: `${base.join('.')}.secret = ${secretLabel}`, detail: 'Must be exactly the Velocity forwarding secret, or players are kicked with “Unable to verify player details”.', status: same ? 'ok' : 'todo', now: p.velSecret ? mask(p.velSecret) : 'empty', need: mask(secret), edit: { server: sv.id, file: p.file, kind: 'yaml', path: [...base, 'secret'], value: `'${secret}'` } });
    } else {
      add({ id: `${sv.id}:secret`, server: sv.id, title: `${base.join('.')}.secret = ${secretLabel}`, detail: secretLabel === 'the customer’s secret' ? 'Paste the customer’s forwarding secret above (from forwarding.secret on their Velocity) to check and set it.' : 'The Velocity’s forwarding secret wasn’t found: start the Velocity once so it creates forwarding.secret.', status: 'manual', now: p.velSecret ? mask(p.velSecret) : 'empty', need: 'the secret' });
    }
    if (sv.facts.props) {
      const om = sv.facts.props.onlineMode;
      add({ id: `${sv.id}:props`, server: sv.id, title: 'server.properties: online-mode=false', detail: 'Required with Velocity forwarding (Velocity does the account check).', status: om === 'false' ? 'ok' : 'todo', now: om || 'not set', need: 'false', edit: { server: sv.id, file: '/server.properties', kind: 'props', key: 'online-mode', value: 'false' } });
    }
  };
  const geyserStep = (sv) => {
    const g = sv.facts.geyser;
    if (!g) return;
    const want = Boolean(sv.route.reached && sv.route.udp && sv.route.bedrockRealIp);
    const trusted = g.enabled && x.shieldIp && g.whitelist.includes(x.shieldIp);
    const ok = want ? trusted : !g.enabled;
    add({
      id: `${sv.id}:geyser`,
      server: sv.id,
      title: want ? `Geyser trusts the shield (${shield})` : 'Geyser PROXY protocol off',
      detail: want ? 'The route sends Bedrock players’ real IPs; Geyser must accept the PROXY header from the shield.' : 'The route doesn’t send a Bedrock PROXY header, so Geyser must not expect one.',
      status: g.format === 'unknown' ? 'manual' : ok ? 'ok' : 'todo',
      now: g.format === 'unknown' ? 'config not recognised' : g.enabled ? `on (${g.whitelist.join(', ') || 'no IPs'})` : 'off',
      need: want ? `on, ${shield}` : 'off',
      edit: g.format === 'unknown' || !x.shieldIp ? null : { server: sv.id, file: sv.geyserFile, kind: 'geyser', value: want, ips: [x.shieldIp] },
    });
    if (g.port && !sv.ports.includes(g.port)) {
      add({ id: `${sv.id}:geyserport`, server: sv.id, title: 'Geyser Bedrock port is one of this server’s ports', status: 'manual', now: String(g.port), need: sv.ports.join(' or '), detail: 'Set bedrock.port to the Java port (the same allocation does both), or add that port as an allocation.' });
    }
  };
  const velocityProxySteps = (pv) => {
    const v = pv.facts.velocity;
    routeStep(pv, `A gateway route reaches the proxy (port ${pv.port})`);
    joinStep(pv);
    if (!v) return add({ id: `${pv.id}:vel`, server: pv.id, title: 'velocity.toml found', status: 'manual', now: 'not found', need: 'velocity.toml', detail: 'Start the Velocity server once so it creates its config.' });
    const want = Boolean(pv.route.reached && pv.route.javaRealIp);
    add({
      id: `${pv.id}:haproxy`,
      server: pv.id,
      title: `velocity.toml: haproxy-protocol = ${want}`,
      detail: want ? 'The route sends each player’s real IP in a PROXY header; Velocity must read it.' : 'Nothing sends a PROXY header to this port, so Velocity must not wait for one.',
      status: v.haproxy === null ? 'manual' : v.haproxy === want ? 'ok' : 'todo',
      now: yes(v.haproxy),
      need: String(want),
      edit: v.haproxy === null ? null : { server: pv.id, file: '/velocity.toml', kind: 'toml-bool', key: 'haproxy-protocol', value: want },
    });
    add({
      id: `${pv.id}:mode`,
      server: pv.id,
      title: 'velocity.toml: player-info-forwarding-mode = "modern"',
      detail: 'Gives backends the real player IP and UUID.',
      status: v.mode === null ? 'manual' : v.mode.toLowerCase() === 'modern' ? 'ok' : 'todo',
      now: v.mode === null ? 'not found' : `"${v.mode}"`,
      need: '"modern"',
      edit: v.mode === null ? null : { server: pv.id, file: '/velocity.toml', kind: 'toml-string', key: 'player-info-forwarding-mode', value: 'modern' },
    });
    add({ id: `${pv.id}:secretfile`, server: pv.id, title: `Forwarding secret exists (${v.secretFileName})`, status: v.secret ? 'ok' : 'manual', now: v.secret ? mask(v.secret) : 'missing', need: 'a secret', detail: v.secret ? null : 'Start the Velocity server once: it creates the secret file.' });
    geyserStep(pv);
  };

  const s = x.self;
  if (x.setup === 'other') {
    add({ id: `${s.id}:other`, server: s.id, title: 'Nothing to set up', status: 'info', detail: 'Not a Minecraft server: the shield passes its ports through as plain TCP if “Any TCP” is on for the route.' });
    return steps;
  }
  if (x.setup === 'direct') {
    routeStep(s, `A gateway route reaches port ${s.port}`);
    joinStep(s);
    if (!s.facts.paper && s.route.javaRealIp) {
      add({ id: `${s.id}:pp`, server: s.id, title: 'Server can read the real player IP', status: 'todo', now: s.facts.software, need: 'Paper', detail: 'Plain Spigot/vanilla can’t read the PROXY header. Turn Java real IP off for this server (Settings), or switch it to Paper.' });
    } else paperProxyStep(s, Boolean(s.route.reached && s.route.javaRealIp), s.route.reached && s.route.javaRealIp ? 'The route sends each player’s real IP in a PROXY header.' : 'Nothing sends a PROXY header to this port.');
    if (s.facts.paper && s.facts.paper.velEnabled) {
      add({ id: `${s.id}:novel`, server: s.id, title: 'Velocity forwarding off (players join directly)', status: 'todo', now: 'on', need: 'off', detail: 'With Velocity forwarding on, players joining directly are kicked (“Unable to verify player details”).', edit: { server: s.id, file: s.facts.paper.file, kind: 'yaml', path: s.facts.paper.legacy ? ['settings', 'velocity-support', 'enabled'] : ['proxies', 'velocity', 'enabled'], value: 'false' } });
    }
    if (s.facts.props && s.facts.props.onlineMode === 'false' && !(s.facts.paper && s.facts.paper.velEnabled)) {
      add({ id: `${s.id}:online`, server: s.id, title: 'server.properties: online-mode=true', status: 'todo', now: 'false', need: 'true', detail: 'Without a proxy, the server itself must check accounts (cracked players could join as anyone).', edit: { server: s.id, file: '/server.properties', kind: 'props', key: 'online-mode', value: 'true' } });
    }
    geyserStep(s);
    return steps;
  }
  if (x.setup === 'proxy-only') {
    velocityProxySteps(s);
    add({ id: `${s.id}:remote-backends`, server: s.id, title: 'Its backends (elsewhere) use the same secret', status: 'manual', detail: 'Each backend on the other host needs Velocity forwarding on, this proxy’s secret, and proxy-protocol false. Their host decides how they’re protected.', copy: s.facts.velocity && s.facts.velocity.secret ? s.facts.velocity.secret : null });
    return steps;
  }
  if (x.setup === 'network-remote') {
    routeStep(s, `A gateway route reaches port ${s.port}`);
    paperProxyStep(s, Boolean(s.route.reached && s.route.javaRealIp), s.route.reached && s.route.javaRealIp ? 'The customer’s Velocity connects through the shield, which adds a PROXY header.' : 'Nothing sends a PROXY header to this port.');
    const pp = steps.find((y) => y.id === `${s.id}:pp`);
    if (pp && pp.status === 'todo' && pp.need === 'true') {
      // switching first would cut their Velocity off: only after they point it at the shield
      pp.careful = 'Do this only after the customer has pointed their Velocity at the shield (step below). Until then their Velocity connects straight to the node and this change cuts it off.';
      pp.detail = `${pp.detail} Do this after the customer’s step below.`;
    }
    paperForwarding(s, x.secret || null, 'the customer’s secret');
    const target = `${(s.join.find((j) => j.gateway) || {}).host || shield}:${s.port}`;
    add({
      id: `${s.id}:customer`,
      server: s.id,
      title: 'Customer’s Velocity connects through the shield',
      status: 'manual',
      detail: `In their velocity.toml [servers], this server must point at the shield, not the node’s IP. If it points at the node, it skips the protection (and the node’s firewall may block it).`,
      copy: `${slug(s.name)} = "${target}"`,
    });
    geyserStep(s);
    return steps;
  }
  // network-local: Velocity + Paper all here
  const pv = x.proxy;
  if (!pv) {
    add({ id: `${s.id}:pickproxy`, server: s.id, title: 'Pick the Velocity proxy', status: 'todo', detail: 'Choose which Velocity server on DreamNodes these backends belong to.' });
    return steps;
  }
  velocityProxySteps(pv);
  const secret = pv.facts.velocity && pv.facts.velocity.secret;
  if (!x.backends.length) add({ id: `${pv.id}:pickbackends`, server: pv.id, title: 'Pick the Paper backends', status: 'todo', detail: 'Tick the servers this Velocity sends players to.' });
  for (const b of x.backends) {
    const head = { id: `${b.id}:head`, server: b.id, title: `Backend “${b.name}” (port ${b.port})`, status: 'info', group: true };
    add(head);
    paperForwarding(b, secret, 'the proxy’s secret');
    paperProxyStep(b, false, 'Its Velocity connects inside the node, without a PROXY header. Bonus: anyone trying to skip Velocity through the shield is refused.');
    const listed = pv.facts.velocity ? pv.facts.velocity.servers.find((e) => b.ports.includes(e.port)) : null;
    const line = `${slug(b.name)} = "${x.nodeAddress || 'NODE-IP'}:${b.port}"`;
    add({
      id: `${b.id}:listed`,
      server: pv.id,
      title: `Listed in the proxy’s velocity.toml [servers]`,
      status: listed ? 'ok' : 'todo',
      now: listed ? `${listed.name} = "${listed.host}:${listed.port}"` : 'missing',
      need: line,
      detail: listed ? null : 'Without this entry Velocity can’t send players to it.',
      copy: listed ? null : line,
      edit: listed || !pv.facts.velocity || !x.nodeAddress ? null : { server: pv.id, file: '/velocity.toml', kind: 'velocity-add-server', name: slug(b.name), value: `${x.nodeAddress}:${b.port}` },
    });
  }
  return steps;
}

/** Apply one edit to a file's text. -> new text or null */
function applyEdit(text, e) {
  if (e.kind === 'yaml') return cfg.yamlSet(text, e.path, e.value);
  if (e.kind === 'toml-bool') return cfg.tomlSetBool(text, e.key, e.value);
  if (e.kind === 'toml-string') return cfg.tomlSetString(text, e.key, e.value);
  if (e.kind === 'props') return cfg.propsSet(text, e.key, e.value);
  if (e.kind === 'geyser') return cfg.geyserSet(text, e.value, e.ips);
  if (e.kind === 'velocity-add-server') {
    const lines = String(text).split('\n');
    const i = lines.findIndex((l) => /^\s*\[servers\]\s*$/.test(l));
    if (i < 0) return null;
    const taken = new Set(cfg.velocityServers(text).map((x) => x.name));
    let name = e.name;
    for (let n = 2; taken.has(name); n++) name = `${e.name}-${n}`;
    lines.splice(i + 1, 0, `${name} = "${e.value}"`);
    return lines.join('\n');
  }
  return null;
}

module.exports = { SETUPS, factsFromFiles, suggestSetup, buildSteps, applyEdit, mask };
