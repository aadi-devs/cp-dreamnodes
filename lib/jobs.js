'use strict';
// Install jobs, built for serverless hosting (Vercel):
//   1. startInstall()  — one short request: SSH in, upload, set DNS, start the installer
//                        and a reporter detached on the VPS, then disconnect.
//   2. handleReport()  — the reporter on the VPS POSTs new log output every few seconds;
//                        each POST is parsed into steps, results and log lines and saved.
//   3. The browser polls the job and its log lines.
// Nothing has to stay connected for the 8–15 minutes an install takes.

const crypto = require('crypto');
const ssh = require('./ssh');
const cloudflare = require('./cloudflare');
const SCRIPTS = require('./scripts.generated');

const STEPS = [
  { id: 'connect', label: 'Connect to VPS', hint: 'SSH login and upload the installer' },
  { id: 'dns', label: 'Point domain', hint: 'Cloudflare A records (DNS only)' },
  { id: 'preflight', label: 'Pre-flight checks', hint: 'OS, resources, ports and DNS' },
  { id: 'deps', label: 'Install dependencies', hint: 'PHP 8.3, MariaDB, Redis, Nginx, Composer' },
  { id: 'database', label: 'Create database', hint: 'MariaDB user and panel database' },
  { id: 'panel', label: 'Download Panel', hint: 'Latest release and PHP packages' },
  { id: 'configure', label: 'Configure Panel', hint: 'Environment, migrations, admin, queue worker' },
  { id: 'webserver', label: 'Web server & SSL', hint: "Nginx and Let's Encrypt" },
  { id: 'wings', label: 'Install Wings', hint: 'Docker and the Wings daemon' },
  { id: 'node', label: 'Create & link node', hint: 'Location, node, allocations, start Wings' },
  { id: 'finish', label: 'Finish', hint: 'Collect login details' },
  { id: 'verify', label: 'Go-live check', hint: 'Open the panel and node from the internet' },
];

const MAX_LOG_ROWS = 8000;
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]/g;

function envFile(vars) {
  return (
    Object.entries(vars)
      .map(([k, v]) => `${k}=${ssh.shq(v == null ? '' : v)}`)
      .join('\n') + '\n'
  );
}

/** Collects changes to one job and writes them in a single save. */
class JobWriter {
  constructor(store, job, extraSecrets = []) {
    this.store = store;
    this.job = job;
    this.patch = {};
    this.rows = [];
    const s = job.secrets || {};
    this.secrets = [s.admin_pass, s.db_pass, s.smtp_pass, ...extraSecrets].filter((x) => x && x.length >= 4);
  }
  mask(text) {
    let out = String(text);
    for (const s of this.secrets) out = out.split(s).join('••••••••');
    return out;
  }
  set(key, value) {
    this.job[key] = value;
    this.patch[key] = value;
  }
  log(type, text) {
    if (type === 'out' && this.job.log_seq >= MAX_LOG_ROWS) return;
    this.set('log_seq', (this.job.log_seq || 0) + 1);
    this.rows.push({ seq: this.job.log_seq, t: Date.now(), type, text: this.mask(text).slice(0, 4000) });
  }
  step(id, state) {
    if (!(id in this.job.steps)) return;
    this.job.steps[id] = state;
    this.set('steps', this.job.steps);
    if (state === 'running') {
      this.set('current_step', id);
      const def = STEPS.find((s) => s.id === id);
      this.log('step', `── ${def ? def.label : id} ──`);
    }
  }
  warn(text) {
    const w = [...(this.job.warnings || []), this.mask(text)];
    this.set('warnings', w);
    this.log('warn', text);
  }
  fail(message) {
    const cur = this.job.current_step;
    if (cur && this.job.steps[cur] === 'running') this.step(cur, 'failed');
    if (!this.job.error) this.set('error', this.mask(message));
    this.set('status', 'failed');
    this.set('finished_at', new Date().toISOString());
  }
  async flush() {
    if (!Object.keys(this.patch).length && !this.rows.length) return;
    const patch = this.patch;
    const rows = this.rows;
    this.patch = {};
    this.rows = [];
    await this.store.save(this.job.id, patch, rows);
  }
}

function newJobRecord({ creds, config, publicSettings }) {
  const id = `${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(4).toString('hex')}`;
  const reportToken = crypto.randomBytes(32).toString('base64url');
  const job = {
    id,
    status: 'running',
    host: creds.host,
    ssh_port: creds.port,
    username: creds.username,
    settings: publicSettings,
    steps: Object.fromEntries(STEPS.map((s) => [s.id, 'pending'])),
    results: {},
    warnings: [],
    secrets: { admin_pass: config.adminPassword, db_pass: config.dbPassword, smtp_pass: config.smtpPassword || '' },
    report_token_hash: sha256(reportToken),
    log_seq: 0,
    log_offset: 0,
    log_partial: '',
  };
  return { job, reportToken };
}

// ---------------------------------------------------------------------------
// 1. Start an install (one request)
// ---------------------------------------------------------------------------
async function startInstall(store, job, { creds, config, reportToken, reportUrl, mode = 'push' }) {
  const w = new JobWriter(store, job, [creds.password, config.cfToken]);
  let conn;
  let ctx;
  const remote = {};

  try {
    w.step('connect', 'running');
    w.log('info', `Connecting to ${creds.username}@${creds.host}:${creds.port} …`);
    await w.flush();
    conn = await ssh.connect(creds);
    const who = await ssh.exec(conn, 'id -u');
    const isRoot = who.out.trim() === '0';
    ctx = { isRoot, password: creds.password };
    w.log('info', `Connected${isRoot ? ' as root' : ` as ${creds.username} (using sudo)`}.`);

    if (!isRoot) {
      const s = ssh.asRoot('true', ctx);
      const r = await ssh.exec(conn, s.cmd, { stdin: s.stdin });
      if (r.code !== 0) throw new Error(`User ${creds.username} cannot use sudo with this password. Log in as root instead.`);
    }

    const base = isRoot ? '/root' : '/tmp';
    remote.dir = `${base}/.dreamnodes-${job.id}`;
    remote.log = `/var/log/dreamnodes-install-${job.id}.log`;
    const mk = await ssh.exec(conn, `mkdir -p -m 700 ${ssh.shq(remote.dir)}`);
    if (mk.code !== 0) throw new Error(`Could not create ${remote.dir} on the server: ${mk.out.trim()}`);

    await ssh.writeFile(conn, `${remote.dir}/install.sh`, SCRIPTS.install, 0o700);
    await ssh.writeFile(conn, `${remote.dir}/reporter.sh`, SCRIPTS.reporter, 0o700);
    await ssh.writeFile(
      conn,
      `${remote.dir}/install.env`,
      envFile({
        PANEL_FQDN: config.panelFqdn,
        NODE_FQDN: config.nodeFqdn,
        USE_SSL: config.ssl ? '1' : '0',
        ADMIN_EMAIL: config.adminEmail,
        ADMIN_USER: config.adminUsername,
        ADMIN_PASS: config.adminPassword,
        ADMIN_FIRST: config.adminFirstName,
        ADMIN_LAST: config.adminLastName,
        DB_PASS: config.dbPassword,
        TIMEZONE: config.timezone,
        LOCATION_SHORT: config.locationShort,
        LOCATION_LONG: config.locationLong,
        NODE_NAME: config.nodeName,
        PORT_START: config.portStart,
        PORT_END: config.portEnd,
        NODE_MEMORY: config.nodeMemory,
        NODE_DISK: config.nodeDisk,
        SKIP_DNS_CHECK: config.skipDnsCheck ? '1' : '0',
        SSH_PORT: creds.port,
        COMPANY_NAME: config.companyName,
        SMTP_HOST: config.smtpHost,
        SMTP_PORT: config.smtpPort,
        SMTP_USER: config.smtpUser,
        SMTP_PASS: config.smtpPassword,
        SMTP_ENC: config.smtpEncryption,
        MAIL_FROM: config.mailFrom,
        PREPULL_IMAGES: config.prepullImages ? '1' : '0',
      }),
      0o600
    );
    await ssh.writeFile(
      conn,
      `${remote.dir}/report.env`,
      envFile({ REPORT_URL: reportUrl, REPORT_TOKEN: reportToken, LOG: remote.log }),
      0o600
    );
    w.log('info', 'Installer uploaded.');
    w.step('connect', 'done');
    await w.flush();

    // ---- DNS via Cloudflare (optional) ----
    const names = [...new Set([config.panelFqdn, config.nodeFqdn].filter(Boolean))];
    if (config.cfToken && names.length) {
      w.step('dns', 'running');
      await w.flush();
      const ipCmd =
        "curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || wget -qO- -T 8 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}'";
      const ipRes = await ssh.exec(conn, `bash -c ${ssh.shq(ipCmd)}`);
      let ip = (ipRes.out.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/) || [])[1];
      if (!ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(creds.host)) ip = creds.host;
      if (!ip) throw new Error('Could not work out the public IP of the VPS for the DNS record.');
      w.log('info', `Public IP of the VPS: ${ip}`);
      for (const name of names) {
        await cloudflare.pointARecord(config.cfToken, name, ip, (msg) => w.log('info', msg));
      }
      w.step('dns', 'done');
    } else {
      w.step('dns', 'skipped');
      if (names.length) w.log('info', `No Cloudflare token — make sure ${names.join(' and ')} already ${names.length > 1 ? 'point' : 'points'} to this VPS.`);
    }
    await w.flush();

    // ---- Launch installer + reporter, both detached ----
    // push: the reporter on the VPS sends progress to this site (needs a public URL, e.g. Vercel).
    // pull: this server reads the log over SSH itself (works on localhost, behind NAT).
    const launch = ssh.asRoot(
      [
        'umask 077',
        `setsid nohup bash ${ssh.shq(`${remote.dir}/install.sh`)} ${ssh.shq(`${remote.dir}/install.env`)} > ${ssh.shq(remote.log)} 2>&1 < /dev/null &`,
        'P=$!',
        mode === 'push'
          ? `setsid nohup bash ${ssh.shq(`${remote.dir}/reporter.sh`)} ${ssh.shq(`${remote.dir}/report.env`)} "$P" > /dev/null 2>&1 < /dev/null &`
          : `rm -f ${ssh.shq(`${remote.dir}/report.env`)}`,
        'echo "$P"',
      ].join('\n'),
      ctx
    );
    const started = await ssh.exec(conn, launch.cmd, { stdin: launch.stdin });
    const pid = (started.out.match(/(\d+)\s*$/) || [])[1];
    if (!pid) throw new Error(`Could not start the installer: ${started.out.trim() || 'no PID returned'}`);
    remote.started = true;
    remote.pid = pid;
    remote.ctx = ctx;
    w.log(
      'info',
      `Installer running on the VPS (PID ${pid}). ${mode === 'push' ? 'Progress is reported back here every few seconds.' : 'Following its output over SSH.'}`
    );
    w.log('info', `Full log on the VPS: ${remote.log}`);
    w.set('last_report_at', new Date().toISOString());
    await w.flush();
  } catch (e) {
    w.log('error', e.message);
    w.fail(e.message);
    if (conn && remote.dir && ctx && !remote.started) {
      try {
        // Don't leave the uploaded config (passwords, token) on the VPS.
        const rm = ssh.asRoot(`rm -rf ${ssh.shq(remote.dir)}`, ctx);
        await ssh.exec(conn, rm.cmd, { stdin: rm.stdin });
      } catch {
        /* best effort */
      }
    }
    await w.flush().catch(() => {});
  } finally {
    if (conn) conn.end();
  }
  return { job, remote };
}

/**
 * Pull mode: follow the installer log over SSH and feed it through handleReport,
 * exactly like the reporter would. Runs in the background of a long-lived server.
 */
async function followInstall(store, jobId, creds, remote) {
  const CHUNK = 200000;
  let conn = null;
  let offset = 0;
  let failures = 0;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  for (;;) {
    try {
      if (!conn) conn = await ssh.connect(creds);
      const st = ssh.asRoot(`stat -c %s ${ssh.shq(remote.log)} 2>/dev/null || echo 0; kill -0 ${remote.pid} 2>/dev/null && echo 1 || echo 0`, remote.ctx);
      const r = await ssh.exec(conn, st.cmd, { stdin: st.stdin });
      const [sizeStr, aliveStr] = r.out.trim().split(/\s+/);
      const size = Number(sizeStr) || 0;
      const alive = aliveStr === '1';
      if (size > offset || !alive) {
        const rd = ssh.asRoot(`tail -c +${offset + 1} ${ssh.shq(remote.log)} | head -c ${CHUNK}`, remote.ctx);
        const { out } = await ssh.execBuffer(conn, rd.cmd, { stdin: rd.stdin });
        const done = !alive && offset + out.length >= size;
        const job = await store.get(jobId);
        if (!job) break;
        const res = await handleReport(store, job, out, { offset, done });
        offset = res.next;
        failures = 0;
        if (res.finished) break;
        if (offset < size) continue;
      }
    } catch (e) {
      failures++;
      if (conn) conn.end();
      conn = null;
      if (failures > 180) {
        const job = await store.get(jobId);
        if (job && job.status === 'running') {
          const w = new JobWriter(store, job);
          w.log('error', `Lost the SSH connection to the VPS (${e.message}). The installer may still be running there.`);
          w.fail(`Lost the SSH connection. Check ${remote.log} on the VPS.`);
          await w.flush();
        }
        return;
      }
      await sleep(10000);
      continue;
    }
    await sleep(2000);
  }
  try {
    if (!conn) conn = await ssh.connect(creds);
    const rm = ssh.asRoot(`rm -rf ${ssh.shq(remote.dir)}`, remote.ctx);
    await ssh.exec(conn, rm.cmd, { stdin: rm.stdin });
  } catch {
    /* best effort */
  } finally {
    if (conn) conn.end();
  }
}

// ---------------------------------------------------------------------------
// 2. Progress reports from the VPS
// ---------------------------------------------------------------------------
function checkReportToken(job, token) {
  if (!job || !job.report_token_hash || !token) return false;
  const a = Buffer.from(sha256(token));
  const b = Buffer.from(job.report_token_hash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function handleLine(w, raw) {
  let line = raw.replace(ANSI, '');
  if (line.includes('\r')) line = line.split('\r').filter(Boolean).pop() || '';
  line = line.replace(/\s+$/, '');
  let m;
  if ((m = line.match(/^::step::([a-z]+)::(start|ok|skip|fail)$/))) {
    const map = { start: 'running', ok: 'done', skip: 'skipped', fail: 'failed' };
    w.step(m[1], map[m[2]]);
  } else if ((m = line.match(/^::result::([a-z_]+)=(.*)$/))) {
    w.set('results', { ...w.job.results, [m[1]]: w.mask(m[2]) });
  } else if ((m = line.match(/^::warn::(.*)$/))) {
    w.warn(m[1]);
  } else if ((m = line.match(/^::error::(.*)$/))) {
    if (!w.job.error) w.set('error', w.mask(m[1]));
    w.log('error', m[1]);
  } else if ((m = line.match(/^::done::(-?\d+)$/))) {
    w.set('results', { ...w.job.results, exit_code: m[1] });
  } else if (line !== '') {
    w.log('out', line);
  }
}

/**
 * Process one chunk from the reporter. Returns { next, finished } for the reporter.
 * offset: byte offset of this chunk in the log; done: installer has exited and this is the last chunk.
 */
async function handleReport(store, job, body, { offset, done }) {
  const verifyStarted = job.steps.verify && job.steps.verify !== 'pending';
  if (job.status !== 'running' || verifyStarted) return { next: Number(job.log_offset), finished: true };
  if (offset !== Number(job.log_offset)) return { next: Number(job.log_offset), finished: false };

  const w = new JobWriter(store, job);
  let buf = Buffer.concat([Buffer.from(job.log_partial || '', 'base64'), body]);
  const lines = [];
  let nl;
  while ((nl = buf.indexOf(0x0a)) !== -1) {
    lines.push(buf.subarray(0, nl).toString('utf8'));
    buf = buf.subarray(nl + 1);
  }
  if (done && buf.length) {
    lines.push(buf.toString('utf8'));
    buf = Buffer.alloc(0);
  }
  for (const l of lines) handleLine(w, l);

  const next = offset + body.length;
  w.set('log_partial', buf.toString('base64'));
  w.set('log_offset', next);
  w.set('last_report_at', new Date().toISOString());

  if (!done) {
    await w.flush();
    return { next, finished: false };
  }

  // ---- Installer finished ----
  const code = job.results.exit_code;
  if (code === '0') {
    w.log('info', 'Installation finished. Checking that everything is reachable from the internet …');
    w.step('verify', 'running');
    await w.flush();
    const problems = await goLiveCheck(job.results, (msg) => w.log('info', msg));
    if (problems.length) {
      for (const p of problems) w.warn(p);
      w.step('verify', 'warn');
    } else {
      w.log('info', `Ready: open ${job.results.panel_url} and log in.`);
      w.step('verify', 'done');
    }
    w.set('status', 'success');
    w.set('finished_at', new Date().toISOString());
  } else {
    w.fail(
      code == null
        ? 'The installer stopped unexpectedly. See the log on the VPS.'
        : job.error || `The installer exited with code ${code}.`
    );
  }
  await w.flush();
  return { next, finished: true };
}

/** Shape a stored job for the browser. Passwords are only included once the install succeeded. */
function publicJob(job) {
  const results = { ...(job.results || {}) };
  delete results.exit_code;
  if (job.status === 'success' && job.secrets) {
    results.admin_pass = job.secrets.admin_pass;
    results.db_pass = job.secrets.db_pass;
  }
  return {
    id: job.id,
    createdAt: job.created_at,
    finishedAt: job.finished_at || null,
    status: job.status,
    host: job.host,
    sshPort: job.ssh_port,
    username: job.username,
    settings: job.settings || {},
    steps: job.steps || {},
    currentStep: job.current_step || null,
    results,
    warnings: job.warnings || [],
    error: job.error || null,
    lastReportAt: job.last_report_at || null,
    logSeq: job.log_seq || 0,
  };
}

// ---------------------------------------------------------------------------
// Go-live check: reach the panel and Wings from outside, like a browser would
// ---------------------------------------------------------------------------

function netReason(e) {
  const code = (e && e.cause && e.cause.code) || (e && e.name) || '';
  if (/CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(code)) return `SSL certificate problem (${code})`;
  if (code === 'ECONNREFUSED') return 'connection refused';
  if (code === 'TimeoutError' || code === 'UND_ERR_CONNECT_TIMEOUT' || code === 'ETIMEDOUT') return 'timed out';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'domain does not resolve yet';
  return code || (e && e.message) || 'unknown error';
}

async function probeUrl(url, okStatuses) {
  try {
    const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(10000) });
    return okStatuses.includes(res.status) ? null : `answered HTTP ${res.status}`;
  } catch (e) {
    return netReason(e);
  }
}

async function goLiveCheck(results, log) {
  const panelUrl = results.panel_url;
  const nodeUrl = results.node_fqdn ? `${results.node_scheme || 'http'}://${results.node_fqdn}:8080/api/system` : null;
  let panelErr = 'not checked';
  let nodeErr = nodeUrl ? 'not checked' : null;
  for (let attempt = 1; attempt <= 4; attempt++) {
    if (panelErr) panelErr = panelUrl ? await probeUrl(`${panelUrl}/auth/login`, [200]) : 'no panel URL reported';
    if (nodeErr) nodeErr = await probeUrl(nodeUrl, [401, 403, 200]);
    if (!panelErr && !nodeErr) break;
    if (attempt < 4) {
      log(`Not reachable yet (${[panelErr && `panel: ${panelErr}`, nodeErr && `node: ${nodeErr}`].filter(Boolean).join(', ')}) — retrying in 8 s`);
      await new Promise((r) => setTimeout(r, 8000));
    }
  }
  const problems = [];
  if (panelErr) {
    problems.push(
      `The panel at ${panelUrl} could not be opened from outside (${panelErr}). Check ports 80/443 in your VPS provider's firewall and that the domain points to the VPS.`
    );
  } else {
    log(`Panel reachable: ${panelUrl}`);
  }
  if (nodeErr) {
    problems.push(
      `Wings at ${nodeUrl.replace('/api/system', '')} could not be reached from outside (${nodeErr}). Open TCP 8080 and 2022 in your VPS provider's firewall, otherwise the node shows offline in the panel.`
    );
  } else if (nodeUrl) {
    log(`Wings reachable: ${nodeUrl.replace('/api/system', '')} — the node will show online in the panel.`);
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Connection test / server probe
// ---------------------------------------------------------------------------

const PROBE = [
  '. /etc/os-release 2>/dev/null',
  'echo "os=${PRETTY_NAME:-unknown}"',
  'echo "os_id=${ID:-unknown}"',
  'echo "os_ver=${VERSION_ID:-unknown}"',
  'echo "arch=$(uname -m)"',
  'echo "cpus=$(nproc 2>/dev/null || echo ?)"',
  'echo "ram=$(free -m | awk \'/^Mem:/{print $2}\')"',
  'echo "disk=$(df -m --output=avail / 2>/dev/null | tail -1 | tr -d \' \')"',
  'echo "virt=$(systemd-detect-virt 2>/dev/null || echo unknown)"',
  'echo "installed=$([ -f /var/www/pterodactyl/.env ] && echo 1 || echo 0)"',
  'echo "wings=$([ -x /usr/local/bin/wings ] && echo 1 || echo 0)"',
  'echo "ip=$(hostname -I 2>/dev/null | awk \'{print $1}\')"',
  'echo "uid=$(id -u)"',
].join('; ');

const SUPPORTED = ['ubuntu:22.04', 'ubuntu:24.04', 'debian:11', 'debian:12'];

async function probe(creds) {
  const conn = await ssh.connect(creds);
  try {
    const { out } = await ssh.exec(conn, `bash -c ${ssh.shq(PROBE)}`);
    const info = {};
    for (const line of out.split('\n')) {
      const i = line.indexOf('=');
      if (i > 0) info[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    }
    const isRoot = info.uid === '0';
    let sudo = isRoot;
    if (!isRoot) {
      const s = ssh.asRoot('true', { isRoot, password: creds.password });
      const r = await ssh.exec(conn, s.cmd, { stdin: s.stdin });
      sudo = r.code === 0;
    }
    const ram = Number(info.ram) || 0;
    const disk = Number(info.disk) || 0;
    const checks = [
      {
        id: 'os',
        label: 'Operating system',
        value: info.os,
        ok: SUPPORTED.includes(`${info.os_id}:${info.os_ver}`),
        fix: 'Use Ubuntu 22.04/24.04 or Debian 11/12',
      },
      { id: 'arch', label: 'CPU', value: `${info.arch} · ${info.cpus} cores`, ok: ['x86_64', 'aarch64'].includes(info.arch) },
      {
        id: 'virt',
        label: 'Virtualisation',
        value: info.virt,
        ok: !['openvz', 'lxc', 'lxc-libvirt'].includes(info.virt),
        fix: 'Docker needs KVM or a dedicated server',
      },
      { id: 'ram', label: 'Memory', value: `${(ram / 1024).toFixed(1)} GB`, ok: ram >= 900, fix: 'Needs at least 1 GB' },
      { id: 'disk', label: 'Free disk', value: `${(disk / 1024).toFixed(1)} GB`, ok: disk >= 8000, fix: 'Needs at least 8 GB free' },
      { id: 'root', label: 'Root access', value: isRoot ? 'root' : sudo ? 'sudo' : 'no sudo', ok: sudo, fix: 'Log in as root' },
      {
        id: 'fresh',
        label: 'Existing panel',
        value: info.installed === '1' ? 'already installed' : 'none',
        ok: info.installed !== '1',
        fix: 'Reinstall the OS for a fresh setup',
      },
    ];
    return { ok: checks.every((c) => c.ok), ip: info.ip, ramMb: ram, diskMb: disk, checks };
  } finally {
    conn.end();
  }
}

module.exports = { STEPS, newJobRecord, startInstall, followInstall, checkReportToken, handleReport, publicJob, probe };
