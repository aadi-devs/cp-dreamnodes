'use strict';
// Auto-protect: keeps every Pterodactyl server behind DreamGate without anyone clicking.
//
// One "run" (every 2 minutes, started by a small timer on the gateway, or by hand):
//   1. A node whose port range is already routed by hand on a gateway is adopted (no gateway change).
//   2. Every server no gateway route reaches yet gets exact-port routes on the auto gateway,
//      to its node's address. Ports another node already uses on that gateway are left alone
//      and reported.
//   3. Pterodactyl IP aliases follow: protected servers (and unused allocations in protected
//      ranges, so new servers start right) are shown as the gateway's name, e.g. aegis.dreamnodes.cloud.
//   4. Server configs are checked through the Client API and fixed when they don't accept what
//      the gateway sends (proxy-protocol, Velocity haproxy-protocol, Geyser whitelist). A server
//      is only restarted when players can't join it as it is.
// Nothing that can't be fixed safely (e.g. a backend behind a customer's own Velocity) is
// touched: it is listed for a human instead.

const crypto = require('crypto');
const ssh = require('./ssh');
const dg = require('./dreamgate');
const wg = require('./wireguard');
const shield = require('./shield');

const I = shield.internal;
const { UserError } = wg;

const LOCK_MS = 4 * 60 * 1000; // a run older than this is assumed dead
const BUDGET_MS = 45 * 1000; // stop starting new config checks after this
const MAX_CHECKS = 4; // config checks per run (each reads a few files)
const ALIAS_EVERY_MS = 15 * 60 * 1000; // unused allocations re-aliased at most this often
const RECHECK = { broken: 5 * 60 * 1000, empty: 15 * 60 * 1000, ok: 6 * 3600 * 1000 };

const TIMER_DIR = '/etc/dreamnodes';
const TIMER_SCRIPT = `${TIMER_DIR}/auto-protect.sh`;

const sha = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');

function publicAuto(a) {
  a = a || {};
  return {
    enabled: Boolean(a.enabled),
    gatewayId: a.gatewayId || null,
    fixConfigs: a.fixConfigs !== false,
    timer: a.timer ? { gatewayId: a.timer.gatewayId, url: a.timer.url, at: a.timer.at } : null,
    lastRun: a.lastRun || null,
  };
}

async function saveAuto(store, patch) {
  const s = await I.getSettings(store); // re-read: a run may have changed other settings meanwhile
  s.auto = { ...(s.auto || {}), ...patch };
  await store.kvPut(I.META, 'settings', s);
  return s;
}

// ---------------------------------------------------------------------------
// one run
// ---------------------------------------------------------------------------
const pick = (gws, id) => (id && gws[id] ? id : Object.keys(gws)[0] || null);

/** Ports of this server that no gateway route reaches, and the ones blocked by another node's route. */
function uncovered(sv, address, live, gwId) {
  const lw = I.liveWant(sv, address, live, {});
  const ports = [...new Set(sv.allocations.map((a) => a.port))];
  const reached = new Set(ports.filter((p) => lw.java.some((x) => {
    const b = I.liveBackend(x.route);
    return b.host === address && (b.port === null ? I.inRange(p, x.route.port) : b.port === p);
  })));
  const missing = ports.filter((p) => !reached.has(p));
  // a route on the auto gateway that already takes this port to some other machine
  const blocked = missing.filter((p) =>
    live.routes.some((x) => x.gatewayId === gwId && !x.route.host && x.route.port != null && I.inRange(p, x.route.port) && I.liveBackend(x.route).host !== address)
  );
  return { missing, blocked };
}

/**
 * Do (or, with dryRun, only list) everything needed so every server is protected, shown as the
 * gateway's name, and configured to accept what the gateway sends.
 */
async function run(store, log = () => {}, { dryRun = false, force = false } = {}) {
  const started = Date.now();
  const s = await I.getSettings(store);
  const a = s.auto || {};
  if (!dryRun && !a.enabled && !force) return { skipped: 'Auto-protect is off.' };
  if (!dryRun && a.runningSince && started - a.runningSince < LOCK_MS) return { skipped: 'Another run is still going.' };
  if (!dryRun) await saveAuto(store, { runningSince: started });

  const actions = []; // { kind, target, text, done }
  const add = (kind, target, text, done = !dryRun) => {
    actions.push({ kind, target, text, done });
    log(`${dryRun && kind !== 'warn' ? 'Would ' : ''}${text}`);
  };
  try {
    let ctx = await I.loadCtx(store);
    const gwId = pick(ctx.gws, a.gatewayId);
    if (!gwId) throw new UserError('Add a DreamGate gateway first (Network → DreamGate).');
    const gw = ctx.gws[gwId];
    let live = await I.liveRoutes(store, ctx.gws, { fresh: true });
    if (live.errors[gwId]) throw new UserError(`Can’t read the routes on ${gw.name}: ${live.errors[gwId]}`);
    let addr = I.guessAddresses(ctx.nodes, ctx.servers, live, ctx.gws, ctx.nodesP);

    // 1. adopt range routes made by hand
    let adopted = false;
    for (const n of ctx.nodes) {
      const p = ctx.nodesP[n.id];
      if (p && p.protected) continue;
      const d = I.detectedRange(live, ctx.gws, addr[n.id].address);
      if (!d) continue;
      if (!dryRun) await shield.adoptNode(store, n.id, { gatewayId: d.gatewayId, port: String(d.route.port) }, () => {});
      add('adopt', n.name, `${dryRun ? 'adopt' : 'Adopted'} the route ${d.route.port} → ${addr[n.id].address} on ${d.gatewayName} as node “${n.name}”’s protection.`);
      adopted = true;
    }
    if (adopted && !dryRun) {
      ctx = await I.loadCtx(store);
      addr = I.guessAddresses(ctx.nodes, ctx.servers, live, ctx.gws, ctx.nodesP);
    }

    // 2. route every server no gateway reaches yet
    const touched = new Set();
    for (const sv of ctx.servers) {
      if (sv.suspended || !sv.allocations.length) continue;
      const address = addr[sv.node] && addr[sv.node].address;
      const nodeName = (ctx.nodes.find((n) => n.id === sv.node) || {}).name || `#${sv.node}`;
      if (!address) {
        add('warn', sv.name, `“${sv.name}” isn’t protected: the address of node “${nodeName}” isn’t known. Set it once on the Protection page.`, false);
        continue;
      }
      const { missing, blocked } = uncovered(sv, address, live, gwId);
      if (!missing.length) continue;
      if (blocked.length) {
        add('warn', sv.name, `“${sv.name}” isn’t protected: port ${blocked.join(', ')} on ${gw.name} already goes to another machine. Give it a free port in Pterodactyl.`, false);
        continue;
      }
      const prev = ctx.serversP[sv.id] || { pteroId: sv.id };
      const p = { ...prev, pteroId: sv.id, name: sv.name, mode: 'own', gatewayId: gwId, address, javaRealIp: prev.javaRealIp ?? null, bedrockRealIp: prev.bedrockRealIp ?? null, auto: true };
      if (!dryRun) {
        await I.syncServerRoutes(store, sv, ctx.nodesP[sv.node], p, () => {}, { force: true, gws: ctx.gws });
        await I.saveServerProf(store, p);
        ctx.serversP[sv.id] = p;
        touched.add(sv.node);
      }
      add('protect', sv.name, `${dryRun ? 'protect' : 'Protected'} “${sv.name}” (port ${missing.join(', ')}) through ${gw.name}, Java real IP on.`);
    }
    if (touched.size) {
      live = await I.liveRoutes(store, ctx.gws, { fresh: true });
      for (const nodeId of touched) {
        const np = ctx.nodesP[nodeId];
        if (np && np.firewall && (np.ssh || np.credRef)) {
          await I.applyFirewall(store, nodeId, ctx, () => {}).catch((e) => add('warn', np.name || `node ${nodeId}`, `Firewall lock on node “${np.name}” couldn’t be updated: ${e.message}`, false));
        }
      }
    }

    // 3. what customers see: the gateway's name
    if (s.autoAlias !== false) {
      if (!I.hasPanelLogin(s)) {
        add('warn', 'IP aliases', 'Customers still see the node’s address: on the Credentials page, mark which server runs the Pterodactyl panel so aliases can be set.', false);
      } else {
        const plan = I.aliasPlan({ servers: ctx.servers, nodesP: ctx.nodesP, gws: ctx.gws, settings: s, live, addr, nodeIds: null });
        const spareDue = plan.spare.length && (!a.aliasAt || started - a.aliasAt > ALIAS_EVERY_MS || touched.size);
        if (plan.drift || spareDue) {
          if (!dryRun) {
            await shield.syncAliases(store, () => {});
            await saveAuto(store, { aliasAt: Date.now() });
          }
          if (plan.drift) add('alias', 'IP aliases', `${dryRun ? 'show' : 'Now showing'} ${Object.entries(plan.want).map(([name, ids]) => `${ids.length} allocation(s) as ${name}`).join(', ')}.`);
        }
      }
    }

    // 4. configs
    if (a.fixConfigs !== false && s.clientKey) {
      const now = Date.now();
      const due = ctx.servers
        .filter((sv) => !sv.suspended && sv.allocations.length)
        .map((sv) => ({ sv, lc: (ctx.serversP[sv.id] || {}).lastCheck }))
        .filter(({ lc }) => {
          if (!lc) return true;
          const age = now - Date.parse(lc.at);
          if (!lc.ok) return age > RECHECK.broken;
          if (lc.software === 'other') return age > RECHECK.empty; // a new server before its first start looks like this
          return age > RECHECK.ok;
        })
        .sort((x, y) => (x.lc ? Date.parse(x.lc.at) : 0) - (y.lc ? Date.parse(y.lc.at) : 0))
        .slice(0, MAX_CHECKS);
      for (const { sv } of due) {
        if (Date.now() - started > BUDGET_MS) break;
        let rep;
        try {
          rep = await shield.checkServer(store, sv.id);
        } catch (e) {
          add('warn', sv.name, `Couldn’t read “${sv.name}”’s files: ${e.message}`, false);
          continue;
        }
        if (rep.ok || !rep.protected) continue;
        // vanilla, Fabric, Forge, plain Spigot: they can't read the PROXY header, so the gateway
        // stops sending it to them (they see the gateway's IP for every player, but players can join)
        const noProxySupport = rep.java && !rep.java.file && rep.java.expected && rep.software === 'spigot';
        if (noProxySupport) {
          const prof = ctx.serversP[sv.id] || {};
          if (!dryRun) {
            const body = { mode: prof.mode || 'inherit', javaRealIp: false, bedrockRealIp: prof.bedrockRealIp ?? null, gatewayId: prof.gatewayId, address: prof.address, udp: prof.udp, anyTcp: prof.anyTcp };
            await shield.saveServer(store, sv.id, body, () => {});
          }
          add('config', sv.name, `${dryRun ? 'turn' : 'Turned'} Java real IP off for “${sv.name}”: it can’t read PROXY protocol (not Paper/Velocity), so players can join it as it is.`);
          continue;
        }
        if (!rep.fixable) {
          add('warn', sv.name, `“${sv.name}” needs a hand: ${rep.problems.join(' ')}`, false);
          continue;
        }
        const javaBroken = Boolean(rep.java && rep.java.current !== rep.java.expected);
        if (!dryRun) {
          const r = await shield.fixServer(store, sv.id, { restart: javaBroken }, () => {});
          add('config', sv.name, `Fixed “${sv.name}”: ${r.changed.join('; ') || 'nothing'}${javaBroken ? ' (restarted, players couldn’t join before)' : ' (applies on its next restart)'}.`);
        } else add('config', sv.name, `fix “${sv.name}”: ${rep.problems.join(' ')}${javaBroken ? ' and restart it' : ''}.`);
      }
    } else if (a.fixConfigs !== false && !s.clientKey) {
      add('warn', 'Configs', 'Server configs aren’t checked: add a Client API key (from a root admin) under Protection → Connections.', false);
    }

    const changed = actions.filter((x) => x.done && x.kind !== 'warn');
    const summary = changed.length ? `${changed.length} change(s): ${changed.map((x) => x.target).join(', ')}` : 'Everything already protected.';
    if (!dryRun) {
      if (changed.length) await I.addLog(store, 'auto', 'Auto-protect', summary);
      await saveAuto(store, { runningSince: null, lastRun: { at: new Date().toISOString(), ms: Date.now() - started, ok: true, summary, actions: actions.slice(0, 40) } });
    }
    return { dryRun, summary, actions };
  } catch (e) {
    if (!dryRun) await saveAuto(store, { runningSince: null, lastRun: { at: new Date().toISOString(), ms: Date.now() - started, ok: false, summary: e.message, actions: actions.slice(0, 40) } });
    throw e;
  }
}

// ---------------------------------------------------------------------------
// the timer on the gateway that starts a run every 2 minutes
// ---------------------------------------------------------------------------
const unit = {
  service: `[Unit]
Description=DreamNodes auto-protect: ask the control panel to protect new servers
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${TIMER_SCRIPT}
`,
  timer: `[Unit]
Description=DreamNodes auto-protect every 2 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
AccuracySec=15s

[Install]
WantedBy=timers.target
`,
};

function timerScript(url, token) {
  return `#!/bin/sh
# Written by DreamNodes Control. Asks the panel to protect new servers (auto-protect).
curl -fsS -m 280 -X POST -H "Authorization: Bearer ${token}" "${url}" -o /dev/null || true
`;
}

async function installTimer(store, gwId, url, token, log) {
  const g = await dg.getGateway(store, gwId);
  await dg.withGateway(store, g, async (conn) => {
    await ssh.exec(conn, `mkdir -p ${TIMER_DIR} && (command -v curl >/dev/null || (apt-get update -qq && apt-get install -y -qq curl) >/dev/null 2>&1)`);
    await ssh.writeFile(conn, TIMER_SCRIPT, timerScript(url, token), 0o700);
    await ssh.writeFile(conn, '/etc/systemd/system/dreamnodes-auto.service', unit.service, 0o644);
    await ssh.writeFile(conn, '/etc/systemd/system/dreamnodes-auto.timer', unit.timer, 0o644);
    const r = await ssh.exec(conn, 'systemctl daemon-reload && systemctl enable --now dreamnodes-auto.timer >/dev/null 2>&1 && systemctl is-active dreamnodes-auto.timer');
    if (!/^active/m.test(r.out)) throw new Error(`The timer didn’t start on ${g.name}: ${r.out.trim().slice(-200)}`);
  });
  log(`Timer started on ${g.name}: it asks this panel to check every 2 minutes.`);
}

async function removeTimer(store, gwId, log) {
  let g;
  try {
    g = await dg.getGateway(store, gwId);
  } catch {
    return; // the gateway is gone, and its timer with it
  }
  try {
    await dg.withGateway(store, g, (conn) =>
      ssh.exec(conn, `systemctl disable --now dreamnodes-auto.timer >/dev/null 2>&1; rm -f /etc/systemd/system/dreamnodes-auto.timer /etc/systemd/system/dreamnodes-auto.service ${TIMER_SCRIPT}; systemctl daemon-reload`)
    );
    log(`Timer removed from ${g.name}.`);
  } catch (e) {
    log(`Couldn’t reach ${g.name} to remove its timer (${e.message}). It will only get “off” answers.`);
  }
}

/** Turn auto-protect on or off, pick its gateway and the name customers see. */
async function saveSettings(store, body, log, { siteUrl }) {
  const s = await I.getSettings(store);
  const a = s.auto || {};
  const gws = (await dg.listGateways(store)).gateways;
  const gwId = body.gatewayId || a.gatewayId || (gws[0] && gws[0].id);
  const fields = {};
  if (!gws.some((g) => g.id === gwId)) fields.gatewayId = 'Pick the gateway new servers go behind';
  const shownAs = String(body.shownAs || '').trim().toLowerCase();
  if (shownAs && !I.ALIAS_RE(shownAs)) fields.shownAs = 'A hostname like aegis.dreamnodes.cloud';
  if (Object.keys(fields).length) throw new UserError('Check the highlighted fields', fields);
  const enabled = body.enabled !== false;
  if (enabled && (!s.pteroUrl || !s.appKey)) throw new UserError('Connect your Pterodactyl panel first (Protection → Connections).');

  if (shownAs) {
    s.shownAs = { ...(s.shownAs || {}), [gwId]: shownAs };
    s.autoAlias = true;
    await store.kvPut(I.META, 'settings', s);
    log(`Protected servers will be shown as ${shownAs}.`);
  }
  const patch = { enabled, gatewayId: gwId, fixConfigs: body.fixConfigs !== false };
  if (enabled) {
    if (!/^https:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(siteUrl)) throw new UserError(`The gateway needs an https address for this panel to call; got ${siteUrl}. Set PUBLIC_URL.`);
    const token = crypto.randomBytes(32).toString('base64url');
    if (a.timer && a.timer.gatewayId !== gwId) await removeTimer(store, a.timer.gatewayId, log);
    await installTimer(store, gwId, `${siteUrl}/api/auto/tick`, token, log);
    patch.tokenHash = sha(token);
    patch.timer = { gatewayId: gwId, url: siteUrl, at: new Date().toISOString() };
  } else {
    if (a.timer) await removeTimer(store, a.timer.gatewayId, log);
    patch.tokenHash = null;
    patch.timer = null;
  }
  const next = await saveAuto(store, patch);
  await I.addLog(store, 'auto', 'Auto-protect', enabled ? `On, through ${(gws.find((g) => g.id === gwId) || {}).name}` : 'Off');
  log(enabled ? 'Auto-protect is on. New servers get protected within about 2 minutes of being created.' : 'Auto-protect is off.');
  return publicAuto(next.auto);
}

/** Called by the gateway's timer, with the token it was given. */
async function tick(store, token) {
  const s = await I.getSettings(store);
  const a = s.auto || {};
  if (!a.tokenHash || !token) return { status: 401 };
  const x = Buffer.from(sha(token));
  const y = Buffer.from(a.tokenHash);
  if (x.length !== y.length || !crypto.timingSafeEqual(x, y)) return { status: 401 };
  if (!a.enabled) return { status: 200, body: { ok: true, skipped: 'off' } };
  const r = await run(store, () => {});
  return { status: 200, body: { ok: true, summary: r.summary || r.skipped } };
}

module.exports = { run, tick, saveSettings, publicAuto, uncovered, timerScript };
