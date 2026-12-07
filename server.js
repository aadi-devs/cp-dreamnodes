'use strict';
// DreamNodes Control — web control panel for DreamNodes infrastructure work.
// Feature 1: one-click Pterodactyl Panel + Wings on a fresh VPS.
//
// Runs on Vercel (serverless; jobs in Supabase) or anywhere with `npm start` (jobs in ./data).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { STEPS, newJobRecord, startInstall, followInstall, checkReportToken, handleReport, publicJob, probe } = require('./lib/jobs');
const { parseCreds, parseInstall } = require('./lib/validate');
const { createStore } = require('./lib/store');
const wg = require('./lib/wireguard');
const dg = require('./lib/dreamgate');
const guide = require('./lib/guide');
const finance = require('./lib/finance');
const shield = require('./lib/shield');
const auto = require('./lib/auto');
const vault = require('./lib/vault');
const box = require('./lib/secretbox');

/** A login picked on the Credentials page replaces host / user / password in the body. */
async function withSavedLogin(body) {
  if (!body || !body.credRef) return { body, key: null };
  const l = await vault.resolve(store, String(body.credRef));
  return { body: { ...body, host: l.host, sshPort: l.port, username: 'root', password: '' }, key: box.decrypt(l.key) };
}

// ---- tiny .env loader for local runs (KEY=VALUE lines) ------------------------------
const envPath = path.join(__dirname, '.env');
if (!process.env.VERCEL && fs.existsSync(envPath)) {
  for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
}

const MAX_PARALLEL = Number(process.env.MAX_PARALLEL_INSTALLS) || 5;
// push = the VPS reports to this site's public URL (Vercel). pull = this server follows the log over SSH (localhost).
const MODE = process.env.VERCEL || process.env.PUBLIC_URL ? 'push' : 'pull';
const store = createStore();

// ---- auth ---------------------------------------------------------------------------
let ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
if (!ADMIN_PASSWORD && !process.env.VERCEL) {
  ADMIN_PASSWORD = crypto.randomBytes(12).toString('base64url');
  console.log(`\n  DreamNodes Control — no ADMIN_PASSWORD set. Login password for this run: ${ADMIN_PASSWORD}\n`);
}
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.createHash('sha256').update(`dn-session:${ADMIN_PASSWORD}:${process.env.CP_DB_SECRET || ''}`).digest('hex');
const SESSION_TTL = 7 * 24 * 3600 * 1000;

function safeEqual(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}
function sign(v) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(v).digest('base64url');
}
// who: 'a' = owner (ADMIN_PASSWORD, full access), 'b' = partner (own password, Finance only).
// ver: the partner password version, so changing/removing it signs the partner out.
function makeToken(who = 'a', ver = 0) {
  const body = `${Date.now() + SESSION_TTL}.${who}.${ver}`;
  return `${body}.${sign(body)}`;
}
/** -> { who, ver } or null */
function validToken(token) {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length === 2) {
    // sessions from before partner logins: owner
    const [exp, sig] = parts;
    return Number(exp) >= Date.now() && safeEqual(sig, sign(exp)) ? { who: 'a', ver: 0 } : null;
  }
  const [exp, who, ver, sig] = parts;
  if (!sig || Number(exp) < Date.now() || !['a', 'b'].includes(who)) return null;
  return safeEqual(sig, sign(`${exp}.${who}.${ver}`)) ? { who, ver: Number(ver) } : null;
}
function getCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return null;
}

// Login rate limit: 10 attempts / 15 min / IP (per server instance).
const attempts = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const list = (attempts.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
  attempts.set(ip, list);
  return list.length >= 10;
}

/** Public base URL the VPS reporter posts back to. */
function publicBaseUrl(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/+$/, '');
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) return `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`;
  return `${req.protocol}://${req.get('host')}`;
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// ---- app ------------------------------------------------------------------------------
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', process.env.VERCEL || process.env.TRUST_PROXY === '1' ? 1 : false);

app.use((req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-store');
  next();
});

// ---- reports from the VPS (token-authenticated, raw body) ----
app.post(
  '/api/report/:id',
  express.raw({ type: () => true, limit: '1mb' }),
  wrap(async (req, res) => {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const job = await store.get(req.params.id);
    if (!checkReportToken(job, token)) return res.status(403).json({ error: 'forbidden' });
    const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const result = await handleReport(store, job, body, {
      offset: Number(req.query.offset) || 0,
      done: req.query.done === '1',
    });
    res.json(result);
  })
);

app.use(express.json({ limit: '64kb' }));

// Public health check: is the app up and can it reach its storage? (No data returned.)
app.get('/api/health', async (_req, res) => {
  const out = { ok: true, storage: store.kind, mode: MODE, login: Boolean(ADMIN_PASSWORD) };
  try {
    await store.kvList('health');
    out.db = 'ok';
  } catch (e) {
    out.ok = false;
    out.db = e.message.replace(/p_secret[^,}]*/g, '');
  }
  res.status(out.ok ? 200 : 503).json(out);
});

app.post(
  '/api/login',
  wrap(async (req, res) => {
    if (!ADMIN_PASSWORD) return res.status(500).json({ error: 'ADMIN_PASSWORD is not set on the server.' });
    const ip = req.ip;
    if (rateLimited(ip)) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
    const pw = typeof req.body.password === 'string' ? req.body.password : '';
    let token = null;
    if (safeEqual(pw, ADMIN_PASSWORD)) token = makeToken('a');
    else {
      const ver = await finance.verifyPartner(store, pw).catch(() => null);
      if (ver !== null) token = makeToken('b', ver);
    }
    if (!token) {
      attempts.get(ip).push(Date.now());
      await new Promise((r) => setTimeout(r, 400));
      return res.status(401).json({ error: 'Wrong password' });
    }
    attempts.delete(ip);
    const secure = req.secure ? '; Secure' : '';
    res.setHeader('Set-Cookie', `dn_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL / 1000}${secure}`);
    res.json({ ok: true });
  })
);

app.post('/api/logout', (_req, res) => {
  res.setHeader('Set-Cookie', 'dn_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  res.json({ ok: true });
});

// Auto-protect: called every 2 minutes by the timer on the gateway, with its own token (no session).
app.post(
  '/api/auto/tick',
  wrap(async (req, res) => {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    try {
      const r = await auto.tick(store, token);
      res.status(r.status).json(r.body || { error: 'forbidden' });
    } catch (e) {
      res.status(e instanceof wg.UserError ? 400 : 500).json({ ok: false, error: e.message });
    }
  })
);

// Everything below needs a session.
app.use(
  '/api',
  wrap(async (req, res, next) => {
    const t = validToken(getCookie(req, 'dn_session'));
    if (!t) return res.status(401).json({ error: 'Not logged in' });
    if (t.who === 'b') {
      // partner: only while their password is still the current one, and only Finance
      const s = await finance.getSettings(store);
      if (!s.partnerHash || s.partnerVer !== t.ver) return res.status(401).json({ error: 'Not logged in' });
      const allowed = req.path === '/me' || (req.path.startsWith('/finance') && !req.path.startsWith('/finance/settings'));
      if (!allowed) return res.status(403).json({ error: 'Your login only has access to Finance.' });
    }
    req.who = t.who;
    next();
  })
);

app.get(
  '/api/me',
  wrap(async (req, res) => {
    const s = await finance.getSettings(store).catch(() => null);
    res.json({ ok: true, steps: STEPS, storage: store.kind, who: req.who, role: req.who === 'a' ? 'owner' : 'partner', name: s ? s.names[req.who] : null });
  })
);

// ---- Finance (owner + partner) ----
const finRoute = (fn) =>
  wrap(async (req, res) => {
    try {
      res.json({ ok: true, result: await fn(req) });
    } catch (e) {
      if (e instanceof finance.FinError) return res.status(e.status).json({ ok: false, error: e.message, fields: e.fields });
      throw e;
    }
  });
const period = (q) => ({
  from: /^\d{4}-\d{2}-\d{2}$/.test(q.from || '') ? q.from : undefined,
  to: /^\d{4}-\d{2}-\d{2}$/.test(q.to || '') ? q.to : undefined,
});
app.get('/api/finance', finRoute((req) => finance.overview(store, period(req.query))));
app.post('/api/finance/entries', finRoute((req) => finance.addEntry(store, req.who, req.body || {})));
app.put('/api/finance/entries/:id', finRoute((req) => finance.editEntry(store, req.who, req.params.id, req.body || {})));
app.delete('/api/finance/entries/:id', finRoute((req) => finance.deleteEntry(store, req.who, req.params.id)));
app.post('/api/finance/entries/:id/restore', finRoute((req) => finance.deleteEntry(store, req.who, req.params.id, true)));
app.put('/api/finance/settings', finRoute((req) => finance.updateSettings(store, req.who, req.body || {})));

// Owner-only setup guide (served behind the login, never as a public file)
// Built from the real setup (panel nodes, gateways, routes); placeholders if they can't be read.
app.get(
  '/api/guide',
  wrap(async (_req, res) => {
    const ov = await shield.overview(store).catch((e) => ({ connected: false, error: e.message, gateways: [], nodes: [] }));
    res.json({ html: guide.render(ov) });
  })
);

app.post(
  '/api/test-connection',
  wrap(async (req, res) => {
    const errors = {};
    const saved = await withSavedLogin(req.body || {}).catch((e) => ({ error: e.message }));
    if (saved.error) return res.status(400).json({ error: saved.error });
    const creds = parseCreds(saved.body, errors);
    if (Object.keys(errors).length) return res.status(400).json({ error: 'Check the highlighted fields', fields: errors });
    if (saved.key) {
      creds.privateKey = saved.key;
      delete creds.password;
    }
    try {
      res.json(await probe(creds));
    } catch (e) {
      res.status(502).json({ error: e.message });
    }
  })
);

app.post(
  '/api/install',
  wrap(async (req, res) => {
    const saved = await withSavedLogin(req.body || {}).catch((e) => ({ error: e.message }));
    if (saved.error) return res.status(400).json({ error: saved.error });
    const { errors, creds, config } = parseInstall(saved.body);
    if (Object.keys(errors).length) return res.status(400).json({ error: 'Check the highlighted fields', fields: errors });
    if (saved.key) {
      creds.privateKey = saved.key;
      delete creds.password;
    }
    // the Cloudflare token saved on the Credentials page, unless one was given here
    if (!config.cfToken && (config.panelFqdn || config.nodeFqdn)) config.cfToken = (await vault.cloudflareToken(store).catch(() => null)) || '';

    const running = (await store.list()).filter((j) => j.status === 'running');
    if (running.length >= MAX_PARALLEL) {
      return res.status(429).json({ error: `Already running ${running.length} installs. Wait for one to finish.` });
    }
    const sameHost = running.find((j) => j.host === creds.host);
    if (sameHost) return res.status(409).json({ error: `An install is already running on ${creds.host}.`, jobId: sameHost.id });

    // eslint-disable-next-line no-unused-vars
    const { adminPassword, dbPassword, cfToken, smtpPassword, ...publicSettings } = config;
    publicSettings.cloudflare = Boolean(cfToken);
    const { job, reportToken } = newJobRecord({ creds, config, publicSettings });
    await store.create(job);

    // Runs SSH + upload + DNS + launch inside this request (well under a minute), then returns.
    const { remote } = await startInstall(store, job, {
      creds,
      config,
      reportToken,
      reportUrl: `${publicBaseUrl(req)}/api/report/${job.id}`,
      mode: MODE,
    });
    if (MODE === 'pull' && remote.started) {
      followInstall(store, job.id, creds, remote).catch((e) => console.error(`Follow ${job.id} failed:`, e));
    }
    res.json({ id: job.id, status: job.status, error: job.error || null });
  })
);

app.get(
  '/api/jobs',
  wrap(async (_req, res) => {
    const jobs = await store.list();
    res.json(
      jobs.map((j) => ({
        id: j.id,
        createdAt: j.created_at,
        finishedAt: j.finished_at,
        status: j.status,
        host: j.host,
        panelDomain: j.panel_domain,
        panelUrl: j.panel_url,
        currentStep: j.current_step,
        error: j.error,
        lastReportAt: j.last_report_at,
      }))
    );
  })
);

app.get(
  '/api/jobs/:id',
  wrap(async (req, res) => {
    const job = await store.get(req.params.id);
    if (!job) return res.status(404).json({ error: 'Not found' });

    // A go-live check that was cut off (e.g. the request timed out) — close the job out.
    const lastReport = job.last_report_at ? Date.parse(job.last_report_at) : 0;
    if (job.status === 'running' && job.steps.verify === 'running' && Date.now() - lastReport > 5 * 60 * 1000) {
      const msg = 'The go-live check did not complete. Open the panel URL to confirm it loads.';
      job.steps.verify = 'warn';
      job.status = 'success';
      job.finished_at = new Date().toISOString();
      job.warnings = [...(job.warnings || []), msg];
      await store.save(job.id, { steps: job.steps, status: job.status, finished_at: job.finished_at, warnings: job.warnings });
    }

    const after = Math.max(0, Number(req.query.after) || 0);
    const logs = await store.logs(job.id, after, 1000);
    res.json({ job: publicJob(job), logs });
  })
);

app.delete(
  '/api/jobs/:id',
  wrap(async (req, res) => {
    await store.remove(req.params.id);
    res.json({ ok: true });
  })
);

// ---- WireGuard tunnels ----
// Each action runs inside its request (typically 20–90 s). While it runs, its log lines are
// saved under the browser-chosen operation id (x-op-id header) so the page can show them live.
function wgAction(fn) {
  return async (req, res) => {
    const opId = /^[a-z0-9-]{8,40}$/.test(req.get('x-op-id') || '') ? req.get('x-op-id') : null;
    const log = [];
    let timer = null;
    let saving = Promise.resolve();
    const save = (extra = {}) => {
      if (!opId) return Promise.resolve();
      saving = saving
        .then(() => store.kvPut('wg_ops', opId, { id: opId, lines: log.slice(-400), updatedAt: Date.now(), ...extra }))
        .catch(() => {});
      return saving;
    };
    const push = (line) => {
      log.push(`${new Date().toISOString().slice(11, 19)}  ${String(line)}`);
      if (opId && !timer) {
        timer = setTimeout(() => {
          timer = null;
          save({ done: false });
        }, 700);
      }
    };
    const finish = async (body) => {
      clearTimeout(timer);
      timer = null;
      await save({ done: true, ok: body.ok, error: body.error || null });
    };
    try {
      const result = await fn(req, push);
      const body = { ok: true, result, log };
      await finish(body);
      res.json(body);
    } catch (e) {
      const status = e instanceof wg.UserError ? 400 : 502;
      if (!(e instanceof wg.UserError)) console.error(e);
      const body = { ok: false, error: e.message, fields: e.fields, scan: e.scan, log };
      await finish(body);
      res.status(status).json(body);
    }
  };
}

app.get(
  '/api/wg/ops/:id',
  wrap(async (req, res) => {
    if (!/^[a-z0-9-]{8,40}$/.test(req.params.id)) return res.status(400).json({ error: 'bad id' });
    res.json((await store.kvGet('wg_ops', req.params.id)) || { id: req.params.id, lines: [], done: false });
  })
);
app.delete(
  '/api/wg/ops/:id',
  wrap(async (req, res) => {
    if (/^[a-z0-9-]{8,40}$/.test(req.params.id)) await store.kvDelete('wg_ops', req.params.id);
    res.json({ ok: true });
  })
);
app.post('/api/wg/scan', wgAction((req) => wg.scanServer(store, req.body || {})));
app.get('/api/wg/hubs/:id/inspect', wgAction((req) => wg.inspectHub(store, req.params.id)));
app.get('/api/wg/hubs/:id/console', wgAction((req) => wg.hubConsole(store, req.params.id, req.query.since)));

app.get('/api/wg/hubs', wrap(async (_req, res) => res.json(await wg.listHubs(store))));
app.post('/api/wg/hubs', wgAction((req, log) => wg.setupHub(store, req.body || {}, log)));
app.delete('/api/wg/hubs/:id', wgAction((req, log) => wg.removeHub(store, req.params.id, log)));
app.get('/api/wg/hubs/:id/status', wgAction((req) => wg.hubStatus(store, req.params.id)));
app.post('/api/wg/nodes', wgAction((req, log) => wg.addNode(store, req.body || {}, log)));
app.put('/api/wg/nodes/:id', wgAction((req, log) => wg.updateNode(store, req.params.id, req.body || {}, log)));
app.delete('/api/wg/nodes/:id', wgAction((req, log) => wg.removeNode(store, req.params.id, log)));

// ---- DreamGate (Minecraft gateway: route players by domain / port / IP) ----
// Same live-log mechanism as the tunnels (x-op-id + /api/wg/ops/:id).
app.get('/api/dg/gateways', wrap(async (_req, res) => res.json(await dg.listGateways(store))));
app.post('/api/dg/gateways', wgAction((req, log) => dg.addGateway(store, req.body || {}, log)));
app.delete('/api/dg/gateways/:id', wgAction((req, log) => dg.removeGateway(store, req.params.id, log)));
app.get('/api/dg/gateways/:id/state', wgAction((req) => dg.gatewayState(store, req.params.id, req.query.since)));
// a route change on the DreamGate page also clears Protection's cached view of the gateways
const dropShieldCache = () => store.kvDelete('sh_cache', 'live').catch(() => {});
app.post('/api/dg/gateways/:id/routes', wgAction(async (req, log) => { await dropShieldCache(); return dg.saveRoute(store, req.params.id, req.body || {}, log); }));
app.delete('/api/dg/gateways/:id/routes', wgAction(async (req, log) => { await dropShieldCache(); return dg.deleteRoute(store, req.params.id, req.query || {}, log); }));
app.post('/api/dg/gateways/:id/update', wgAction((req, log) => dg.updateGateway(store, req.params.id, log)));
app.post('/api/dg/gateways/:id/restart', wgAction((req, log) => dg.restartGateway(store, req.params.id, log)));
app.put('/api/dg/gateways/:id/settings', wgAction((req, log) => dg.updateSettings(store, req.params.id, req.body || {}, log)));

// ---- Credentials: every login and key in one place ----
app.get(
  '/api/credentials',
  wrap(async (_req, res) => {
    const [v, sh] = await Promise.all([vault.overview(store), shield.credentialsInfo(store)]);
    res.json({ ...v, ...sh });
  })
);
app.post(
  '/api/credentials/servers',
  wgAction(async (req, log) => {
    const body = req.body || {};
    const res = await vault.addServer(store, body, log);
    // a panel server or a node is put to work right away
    if (body.role === 'panel') await shield.setPanelLogin(store, { ref: res.ref, dir: body.dir }, log).catch((e) => log(`WARNING: saved, but not set as the panel server: ${e.message}`));
    if (body.role === 'node' && body.pteroNodeId) await shield.setNodeLogin(store, body.pteroNodeId, { ref: res.ref }, log).catch((e) => log(`WARNING: saved, but not linked to the Pterodactyl node: ${e.message}`));
    return res;
  })
);
app.put('/api/credentials/servers/roles', wgAction((req, log) => vault.setRoles(store, String((req.body || {}).ref || ''), (req.body || {}).roles, log)));
app.put('/api/credentials/servers/role', wgAction((req, log) => vault.setRole(store, String((req.body || {}).ref || ''), String((req.body || {}).role || ''), (req.body || {}).on !== false, log)));
app.post('/api/credentials/servers/test', wgAction((req, log) => vault.testServer(store, String((req.body || {}).ref || ''), log)));
app.put('/api/credentials/servers/rename', wgAction((req) => vault.renameServer(store, String((req.body || {}).ref || ''), req.body || {})));
app.delete('/api/credentials/servers', wgAction((req, log) => vault.removeServer(store, String(req.query.ref || ''), log)));
app.put('/api/credentials/cloudflare', wgAction((req, log) => vault.saveCloudflare(store, req.body || {}, log)));
app.put('/api/credentials/panel', wgAction((req, log) => shield.setPanelLogin(store, req.body || {}, log)));
app.put('/api/credentials/nodes/:id', wgAction((req, log) => shield.setNodeLogin(store, req.params.id, req.body || {}, log)));

// ---- Protection (one-click DDoS protection for Pterodactyl nodes and servers, via DreamGate) ----
app.get(
  '/api/shield',
  wrap(async (_req, res) => {
    try {
      res.json(await shield.overview(store, { fresh: _req.query.fresh === '1' }));
    } catch (e) {
      if (e instanceof wg.UserError) return res.status(400).json({ error: e.message });
      throw e;
    }
  })
);
app.put('/api/shield/auto', wgAction((req, log) => auto.saveSettings(store, req.body || {}, log, { siteUrl: publicBaseUrl(req) })));
app.post('/api/shield/auto/run', wgAction((req, log) => auto.run(store, log, { dryRun: Boolean((req.body || {}).dryRun), force: true })));
app.put('/api/shield/connection', wgAction((req, log) => shield.saveConnection(store, req.body || {}, log)));
app.post('/api/shield/panel-ssh', wgAction((req, log) => shield.savePanelSsh(store, req.body || {}, log)));
app.delete('/api/shield/panel-ssh', wgAction((_req, log) => shield.removePanelSsh(store, log)));
app.put('/api/shield/aliases', wgAction((req, log) => shield.saveAliasSettings(store, req.body || {}, log)));
app.post('/api/shield/aliases/sync', wgAction((_req, log) => shield.syncAliases(store, log)));
app.post('/api/shield/verify', wgAction((_req, log) => shield.verify(store, log)));
app.post('/api/shield/nodes/:id/ssh', wgAction((req, log) => shield.setNodeSsh(store, req.params.id, req.body || {}, log)));
app.post('/api/shield/nodes/:id/protect', wgAction((req, log) => shield.protectNode(store, req.params.id, req.body || {}, log)));
app.delete('/api/shield/nodes/:id/protect', wgAction((req, log) => shield.unprotectNode(store, req.params.id, log)));
app.post('/api/shield/nodes/:id/adopt', wgAction((req, log) => shield.adoptNode(store, req.params.id, req.body || {}, log)));
app.put('/api/shield/nodes/:id/address', wgAction((req, log) => shield.setNodeAddress(store, req.params.id, req.body || {}, log)));
app.get('/api/shield/owners/:id/network', wgAction((req, log) => shield.inspectNetwork(store, req.params.id, log)));
app.post('/api/shield/owners/:id/network', wgAction((req, log) => shield.networkSetup(store, req.params.id, req.body || {}, log)));
app.put('/api/shield/servers/:id', wgAction((req, log) => shield.saveServer(store, req.params.id, req.body || {}, log)));
app.post('/api/shield/servers/:id/sync', wgAction((req, log) => shield.syncServer(store, req.params.id, log)));
app.post('/api/shield/servers/:id/details', wgAction((req, log) => shield.serverDetails(store, req.params.id, req.body || {}, log)));
app.post('/api/shield/servers/:id/apply', wgAction((req, log) => shield.applySetup(store, req.params.id, req.body || {}, log)));
app.get('/api/shield/servers/:id/check', wgAction((req, log) => shield.checkServer(store, req.params.id, log)));
app.post('/api/shield/servers/:id/fix', wgAction((req, log) => shield.fixServer(store, req.params.id, req.body || {}, log)));

app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found' }));

// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: err.message || 'Server error' });
});

// Local runs serve the UI from ./public (on Vercel the CDN serves it).
app.use(express.static(path.join(__dirname, 'public'), { extensions: ['html'] }));

module.exports = app;

if (require.main === module) {
  const PORT = Number(process.env.PORT) || 3000;
  const HOST = process.env.HOST || '0.0.0.0';
  app.listen(PORT, HOST, () => {
    console.log(`DreamNodes Control running on http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT} (storage: ${store.kind}, mode: ${MODE})`);
  });
}
