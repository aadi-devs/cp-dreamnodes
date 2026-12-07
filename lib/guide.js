'use strict';
// Owner-only setup guide for DreamGate / Dream Shield. Served by GET /api/guide behind the
// login (never from public/), so nobody sees it without the admin password.
// The addresses, node names and port range come from the real setup (Pterodactyl nodes,
// DreamGate gateways and their routes, via the Protection overview), not from fixed values.
// The page builds its table of contents from the <h2> headings.

// Shown when a value can't be read yet (panel not connected, no gateway added, …).
const UNKNOWN = { SHIELD: '[shield IP]', NODE: '[node IP]', RANGE: '[port range]', GW: '[gateway]', NODE_NAME: '[game node]' };

/** Keep a value from the panel or a gateway safe to drop into the HTML and code blocks. */
const safe = (v) => String(v == null ? '' : v).replace(/[<>&"'`$\\]/g, '').trim();

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const code = (file, text) =>
  `<div class="g-code"><div class="g-file">${esc(file)}</div><pre><code>${esc(text.replace(/^\n/, '').replace(/\s+$/, ''))}</code></pre></div>`;
const note = (html, kind = '') => `<div class="g-note ${kind}">${html}</div>`;
const steps = (items) => `<ol class="g-steps">${items.map((i) => `<li>${i}</li>`).join('')}</ol>`;
const ul = (items) => `<ul class="g-list">${items.map((i) => `<li>${i}</li>`).join('')}</ul>`;
const table = (head, rows) =>
  `<div class="g-tw"><table class="g-table"><thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`)
    .join('')}</tbody></table></div>`;
const flow = (parts) =>
  `<div class="g-flow">${parts.map((p, i) => (i ? '<span class="g-arrow">→</span>' : '') + `<span class="g-hop${p.hot ? ' hot' : ''}"><b>${p.t}</b><small>${p.s}</small></span>`).join('')}</div>`;

/** Pick the node and gateway the guide's examples use, from the Protection overview. */
function factsFrom(ov) {
  const gws = (ov && ov.gateways) || [];
  const nodes = ((ov && ov.nodes) || []).filter((n) => !n.missing);
  const gwOf = (n) => {
    const id = (n.profile && n.profile.protected && n.profile.gatewayId) || (n.detected && n.detected.gatewayId);
    return gws.find((g) => g.id === id) || null;
  };
  const primary =
    nodes.find((n) => n.profile && n.profile.protected && n.address) ||
    nodes.find((n) => n.detected && n.address) ||
    nodes.find((n) => n.address) ||
    nodes[0] ||
    null;
  const gw = (primary && gwOf(primary)) || gws[0] || null;
  const range = primary && ((primary.profile && primary.profile.protected && primary.profile.range) || (primary.detected && primary.detected.route && primary.detected.route.port));
  return {
    connected: Boolean(ov && ov.connected),
    error: (ov && ov.error) || null,
    gateways: gws.map((g) => ({ name: safe(g.name), ip: safe(g.ip), shownAs: safe(g.shownAs) || null, shownOk: g.shownOk })),
    nodes: nodes.map((n) => {
      const g = gwOf(n);
      const r = (n.profile && n.profile.protected && n.profile.range) || (n.detected && n.detected.route && n.detected.route.port) || null;
      return {
        name: safe(n.name),
        fqdn: safe(n.fqdn) || null,
        address: safe(n.address) || null,
        addressSource: n.addressSource || null,
        range: r ? safe(String(r).replace('-', '–')) : null,
        gateway: g ? safe(g.name) : null,
        protected: Boolean(n.profile && n.profile.protected),
        detected: Boolean(n.detected),
        servers: n.servers || 0,
        maintenance: Boolean(n.maintenance),
      };
    }),
    SHIELD: (gw && safe(gw.ip)) || UNKNOWN.SHIELD,
    SHOWN: (gw && (safe(gw.shownAs) || safe(gw.ip))) || UNKNOWN.SHIELD,
    GW: (gw && safe(gw.name)) || UNKNOWN.GW,
    NODE: (primary && safe(primary.address)) || UNKNOWN.NODE,
    NODE_NAME: (primary && safe(primary.name)) || UNKNOWN.NODE_NAME,
    RANGE: range ? safe(String(range).replace('-', '–')) : UNKNOWN.RANGE,
  };
}

const SRC = { saved: 'saved on Protection', allocations: 'from its allocations', routes: 'from DreamGate routes' };

/** The "your setup right now" section: every real node and gateway, as read just now. */
function setupSection(f) {
  let warn = '';
  if (f.error) warn = note(`Couldn’t read the panel just now: ${esc(f.error)}.${f.connected ? ' Showing what was saved before.' : ''}`, 'warn');
  else if (!f.connected) warn = note('The Pterodactyl panel isn’t connected yet (<b>Protection → Connections</b>), so the nodes below can’t be read. The guide shows placeholders like <code>[node IP]</code> until it is.', 'warn');
  const gwRows = f.gateways.map((g) => [
    `<b>${g.name}</b>`,
    `<code>${g.ip || '?'}</code>`,
    g.shownAs ? `<code>${g.shownAs}</code>${g.shownOk === false ? ' <small>(doesn’t point to this gateway yet)</small>' : ''}` : '<small>its IP</small>',
  ]);
  const nodeRows = f.nodes.map((n) => [
    `<b>${n.name}</b>${n.fqdn ? `<br><small><code>${n.fqdn}</code></small>` : ''}${n.maintenance ? ' <small>(maintenance)</small>' : ''}`,
    n.address ? `<code>${n.address}</code>${n.addressSource ? `<br><small>${SRC[n.addressSource] || ''}</small>` : ''}` : '<small>unknown: set it on Protection</small>',
    n.range ? `<code>${n.range}</code>` : '—',
    n.protected ? `Protected via <b>${n.gateway || '?'}</b>` : n.detected ? `Route found on <b>${n.gateway || '?'}</b> (not managed)` : 'Not protected',
    String(n.servers),
  ]);
  return `
<section id="g-setup">
  <h2>Your setup right now</h2>
  <p>Read live from your Pterodactyl panel and DreamGate gateways when this page opened. The examples in this guide use <b>${f.NODE_NAME}</b> (<code>${f.NODE}</code>) behind <b>${f.GW}</b> (<code>${f.SHIELD}</code>), port range <code>${f.RANGE}</code>.</p>
  ${warn}
  <h3>Gateways</h3>
  ${gwRows.length ? table(['Gateway', 'IP players reach', 'Shown to customers as'], gwRows) : note('No DreamGate gateway added yet (<b>Network → DreamGate</b>).')}
  <h3>Game nodes</h3>
  ${nodeRows.length ? table(['Node', 'Address DreamGate forwards to', 'Port range', 'Protection', 'Servers'], nodeRows) : f.connected ? note('The panel has no nodes yet.') : ''}
</section>`;
}

function render(overview) {
  const f = factsFrom(overview);
  const { SHIELD, SHOWN, GW, NODE, NODE_NAME, RANGE } = f;
  return setupSection(f) + `
<section id="g-overview">
  <h2>How it fits together</h2>
  <p>Every customer server is reached through <b>${GW}</b> (Dream Shield, <code>${SHIELD}</code>). DreamGate on ${GW} forwards each port in <b>${RANGE}</b> to the <b>same port</b> on the game node, so a player joining <code>${SHIELD}:25581</code> lands on <code>${NODE}:25581</code>.</p>
  ${flow([
    { t: 'Player', s: 'joins shield IP:port' },
    { t: `${GW} · Dream Shield`, s: `${SHIELD} (DreamGate)`, hot: true },
    { t: 'Game node', s: `${NODE} · same port` },
  ])}
  <h3>What the current setup assumes</h3>
  ${table(
    ['Piece', 'Setting', 'Why it matters'],
    [
      ['DreamGate route', `<code>${RANGE}</code> → <code>${NODE}</code>, same port, Minecraft + any TCP`, 'One route covers every customer server.'],
      ['Java real IP', 'On for the range', 'Every Java server must have <code>proxy-protocol: true</code>, or nobody can join it.'],
      ['UDP / Bedrock real IP', 'Only if ticked on the route', 'Needed for Geyser and voice chat; Bedrock real IP needs a Geyser setting (see “Bedrock (Geyser) and voice chat” below).'],
      [`${GW} firewall`, `TCP (and UDP) ${RANGE} allowed`, 'Without it players time out before reaching DreamGate.'],
      [`${NODE_NAME} firewall`, `Only <code>${SHIELD}</code> allowed into ${RANGE}`, 'Attackers can’t skip the shield and hit the node directly.'],
      [`${GW} itself`, 'No customer servers in the range', 'DreamGate holds those ports; a server there can’t start.'],
      [`Velocity on ${GW}`, '25565 and 25568 carved out of the range', 'So it can restart without DreamGate grabbing its ports.'],
    ]
  )}
  ${note('<b>Golden rule:</b> whatever “Real player IP” says on the DreamGate route, the server behind it must match. Real IP on ⇒ the server must expect PROXY protocol. Real IP off ⇒ it must not. A mismatch shows up as <i>End of stream</i> in Minecraft.', 'warn')}
</section>

<section id="g-paper">
  <h2>Guide 1 · A normal Paper server</h2>
  <p>A customer with one Paper (or Purpur) server on our hosting. Players join it directly through Dream Shield.</p>
  ${flow([
    { t: 'Player', s: `${SHIELD}:25581` },
    { t: 'Dream Shield', s: 'adds the player’s real IP', hot: true },
    { t: 'Paper', s: `${NODE}:25581` },
  ])}
  <h3>Set it up</h3>
  ${steps([
    `<b>Create the server</b> in Pterodactyl on <b>${NODE_NAME}</b>, with an allocation in <b>${RANGE}</b>. Not on ${GW}.`,
    `<b>Show the right address to the customer:</b> in <i>Admin → Nodes → (node) → Allocation</i>, give the node’s allocations the IP alias <code>${SHOWN}</code>. The customer’s panel then shows <code>${SHOWN}:25581</code> instead of the node’s real IP.`,
    'Start the server once so its config files are created, then stop it.',
    'Turn on PROXY protocol (because Java real IP is on for the range):',
  ])}
  ${code('config/paper-global.yml', `
proxies:
  proxy-protocol: true      # Dream Shield sends the player's real IP
  velocity:
    enabled: false
  bungee-cord:
    online-mode: true`)}
  ${steps([
    'In <code>server.properties</code> keep <code>online-mode=true</code> (or <code>false</code> for a cracked server, that’s fine too).',
    'Start it and join <code>' + SHIELD + ':&lt;port&gt;</code>.',
    'Check the server console shows the player’s own IP, e.g. <code>Steve[/106.219.71.11:51234] logged in</code>. If it shows <code>' + SHIELD + '</code>, PROXY protocol isn’t on.',
  ])}
  <h3>Servers that can’t read PROXY protocol</h3>
  <p>Vanilla, Fabric and Forge don’t understand PROXY protocol on their own. For those, add an <b>exact-port route</b> on the DreamGate page for just that port with <b>Java real IP off</b> (backend <code>${NODE}</code>, same port). An exact port always beats the range. That server then sees <code>${SHIELD}</code> for every player, so IP bans there ban everyone.</p>
  ${note('Older Paper (1.18 and below) has the setting in <code>paper.yml</code> → <code>settings.proxy-protocol: true</code>.')}
</section>

<section id="g-velocity">
  <h2>Guide 2 · Velocity + Paper, both on our hosting</h2>
  <p>A network: one Velocity proxy that players join, and one or more Paper servers behind it. All of it on our node.</p>
  ${flow([
    { t: 'Player', s: `${SHIELD}:25590` },
    { t: 'Dream Shield', s: 'real IP → Velocity', hot: true },
    { t: 'Velocity', s: `${NODE}:25590` },
    { t: 'Paper lobby / survival', s: 'internal, no shield' },
  ])}
  <h3>1. Create the servers</h3>
  ${steps([
    `One <b>Velocity</b> server and the <b>Paper</b> backends, all on the same node, each with its own allocation in ${RANGE}.`,
    'Note each Paper server’s port: Velocity needs them.',
  ])}
  <h3>2. Velocity</h3>
  ${code('velocity.toml', `
bind = "0.0.0.0:25590"                 # Velocity's own port (the egg usually sets this)
online-mode = true
player-info-forwarding-mode = "modern"
forwarding-secret-file = "forwarding.secret"

[servers]
lobby = "172.18.0.1:25591"             # Paper backends on the SAME node: Docker gateway + their port
survival = "172.18.0.1:25592"
try = ["lobby"]

[advanced]
haproxy-protocol = true                # Dream Shield sends the real player IP to Velocity`)}
  ${ul([
    '<code>172.18.0.1</code> is the Pterodactyl Docker gateway on the node, so containers reach each other without going out to the internet. Check it on the node with <code>ip -4 addr show pterodactyl0</code>.',
    'Copy the secret from Velocity’s <code>forwarding.secret</code> file for the next step.',
    `Keep <code>login-ratelimit</code> as it is: with <code>haproxy-protocol</code> on, every player has their own IP, so it works normally.`,
  ])}
  <h3>3. Each Paper backend</h3>
  ${code('config/paper-global.yml', `
proxies:
  proxy-protocol: false     # Velocity connects directly, NOT through Dream Shield
  velocity:
    enabled: true
    online-mode: true
    secret: 'paste-forwarding.secret-here'`)}
  ${code('server.properties', `
online-mode=false`)}
  ${ul([
    '<b>Why <code>proxy-protocol: false</code> here:</b> Velocity talks to the backends inside the node, so no PROXY header arrives. As a bonus, anyone trying to join a backend port through the shield is refused, so players can’t skip Velocity.',
    '<code>online-mode=false</code> on backends is normal with Velocity: Velocity does the login checks and forwards the player securely with the secret.',
  ])}
  <h3>4. Test</h3>
  ${steps([
    'Restart Velocity and all backends.',
    `Join <code>${SHIELD}:25590</code>. You should land in the lobby.`,
    'Velocity console shows the player’s real IP; the backend console shows the same IP (passed on by modern forwarding).',
  ])}
  ${note('Backends on a <b>different node</b>: use that node’s address instead of <code>172.18.0.1</code>, and allow this node to reach it in that node’s firewall (the current rule only lets the shield in).', 'warn')}
</section>

<section id="g-external">
  <h2>Guide 3 · Velocity elsewhere + Paper on our hosting</h2>
  <p>The customer keeps their Velocity at another host and buys only the Paper server(s) from us. Velocity reaches our Paper server <b>through Dream Shield</b>, like a player would.</p>
  ${flow([
    { t: 'Player', s: 'their Velocity address' },
    { t: 'Velocity', s: 'other host' },
    { t: 'Dream Shield', s: `${SHIELD}:25600`, hot: true },
    { t: 'Paper', s: `${NODE}:25600` },
  ])}
  <h3>1. Their Velocity (at the other host)</h3>
  ${code('velocity.toml', `
player-info-forwarding-mode = "modern"

[servers]
survival = "${SHIELD}:25600"     # our Dream Shield address + their Paper port
try = ["survival"]

[advanced]
haproxy-protocol = false          # leave as their own host needs (usually false)`)}
  <h3>2. Our Paper server</h3>
  ${code('config/paper-global.yml', `
proxies:
  proxy-protocol: true      # the connection comes through Dream Shield, which adds a PROXY header
  velocity:
    enabled: true
    online-mode: true
    secret: 'their-forwarding.secret'`)}
  ${code('server.properties', `
online-mode=false`)}
  ${ul([
    '<b>Both settings are needed.</b> <code>proxy-protocol: true</code> unwraps Dream Shield’s header (which carries the Velocity host’s IP), then modern forwarding replaces it with the real player’s IP and UUID.',
    'If you set Java real IP <b>off</b> for this port, set <code>proxy-protocol: false</code> instead. Everything else stays the same.',
  ])}
  <h3>What to tell the customer</h3>
  ${ul([
    '<b>Dream Shield protects the Paper server, not their Velocity.</b> Players connect to their Velocity first, so an attack on that host still takes their network down. Hosting Velocity with us (Guide 2) protects the whole path.',
    'Every player goes their-host → us, so ping adds up. A Velocity host in India or Singapore keeps it low.',
    'The forwarding secret is what stops strangers joining the Paper server with fake names. It must match exactly and stay private.',
  ])}
</section>

<section id="g-bedrock">
  <h2>Bedrock (Geyser) and voice chat</h2>
  <p>These use <b>UDP</b>, so the DreamGate route needs <b>Also forward UDP</b> ticked. Also allow UDP ${RANGE} in the ${GW} firewall.</p>
  <h3>Geyser</h3>
  ${steps([
    'Install Geyser on the server players join: the Paper server (Guide 1) or Velocity (Guides 2 and 3; for Guide 3 Geyser must be on their Velocity, which isn’t behind the shield).',
    'Set Geyser’s Bedrock port to the <b>same port</b> as the Java server, so the one allocation does both:',
  ])}
  ${code('plugins/Geyser-*/config.yml', `
bedrock:
  port: 25581              # same number as the Java port`)}
  <h3>Bedrock real IP (optional)</h3>
  <p>With <b>Bedrock real IP</b> ticked on the route, DreamGate sends each Bedrock player’s IP to Geyser. Every Geyser on those ports then needs:</p>
  ${code('plugins/Geyser-*/config.yml', `
advanced:
  bedrock:
    haproxy-protocol-whitelisted-ips:
      - ${SHIELD}
# older Geyser: bedrock: enable-proxy-protocol: true
#               bedrock: proxy-protocol-whitelisted-ips: [ "${SHIELD}" ]`)}
  ${note('<b>All or nothing per route.</b> Once Bedrock real IP is on for the range, a Geyser without this setting can’t be joined by Bedrock players. If a customer can’t change it, give their port an exact-port route with UDP on and Bedrock real IP off.', 'warn')}
  <h3>Simple Voice Chat</h3>
  ${code('config/voicechat/voicechat-server.properties', `
port=25581           # the server's own allocation port (UDP)
voice_host=          # empty: clients use the address they joined with`)}
  <p>Voice chat never gets a PROXY header (DreamGate only adds it to Bedrock traffic), so it works with or without Bedrock real IP.</p>
</section>

<section id="g-trouble">
  <h2>Troubleshooting</h2>
  <p>Open <b>Live console</b> on the DreamGate page and have someone join. The line that shows up (or doesn’t) tells you where it breaks.</p>
  ${table(
    ['What you see', 'Cause', 'Fix'],
    [
      ['No DreamGate log line at all', `Traffic never reached ${GW}`, `${GW} firewall not allowing the port, or a Cloudflare record set to proxied (orange cloud). DNS must be grey cloud.`],
      ['<code>backend … timed out</code>', `${GW} can’t reach the node port`, `Firewall rule on the node missing for that port / not from ${SHIELD}, or the node is down.`],
      ['<code>backend … ECONNREFUSED</code>', 'Nothing listening on that node port', 'Server stopped, wrong allocation, or the server is on a different node.'],
      ['Minecraft says <i>End of stream</i>', 'PROXY protocol mismatch', 'Route has Java real IP on but the server has <code>proxy-protocol: false</code> (or the other way round).'],
      ['Console shows <code>' + SHIELD + '</code> for every player', 'Real IP not reaching the server', 'Turn on <code>proxy-protocol: true</code> (Paper) / <code>haproxy-protocol = true</code> (Velocity), with real IP on for the route.'],
      ['<i>This server requires you to connect with Velocity</i>', 'Backend has Velocity forwarding on', 'Players are hitting a backend directly, or Velocity’s <code>[servers]</code> points at the wrong port.'],
      ['<i>Unable to verify player details</i> / <i>invalid forwarding</i>', 'Secret mismatch', 'Paste Velocity’s <code>forwarding.secret</code> into each backend again, exactly.'],
      ['Port shows red: <i>already in use</i>', `Something on ${GW} holds it`, `Usually a Pterodactyl server on ${GW}. Move it to the node, or carve that port out of the range.`],
      ['Bedrock players can’t join', 'UDP or Geyser setting', `UDP ticked on the route? UDP allowed on ${GW}’s firewall? With Bedrock real IP on, is the shield IP whitelisted in Geyser?`],
    ]
  )}
</section>

<section id="g-checklist">
  <h2>Checklists</h2>
  <h3>New customer server</h3>
  ${steps([
    `Created on ${NODE_NAME}, allocation inside ${RANGE}, alias shows the shield address.`,
    'Config matches the route: <code>proxy-protocol</code> (Java), Geyser whitelist (Bedrock real IP).',
    'Test join; Live console shows the route line; server console shows the real IP.',
  ])}
  <h3>New game node</h3>
  ${steps([
    'Add a DreamGate route for the node’s port range → the new node’s IP, same port. Ranges must not overlap other nodes’ ranges.',
    `Firewall on the new node: allow ${RANGE} only from <code>${SHIELD}</code>.`,
    `${GW} firewall: allow the new range (TCP and UDP).`,
    'Set the node’s allocation IP alias to the shield address.',
  ])}
</section>
`;
}

module.exports = { render, factsFrom };
