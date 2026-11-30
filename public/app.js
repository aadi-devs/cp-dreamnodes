/* DreamNodes Control — front end (vanilla JS, no build step) */
(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const el = (tag, attrs = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'html') node.innerHTML = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : v);
    }
    for (const c of children.flat()) if (c != null && c !== false) node.append(c.nodeType ? c : document.createTextNode(String(c)));
    return node;
  };

  const ICONS = {
    copy: '<svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    eye: '<svg viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
    check: '<svg viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5"/></svg>',
    x: '<svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>',
    ext: '<svg viewBox="0 0 24 24"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
    skip: '<svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg>',
  };

  let STEPS = [];
  let stream = null;
  let elapsedTimer = null;
  let historyTimer = null;

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------
  async function api(method, url, body) {
    const res = await fetch(url, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : {},
      body: body ? JSON.stringify(body) : undefined,
      credentials: 'same-origin',
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      /* empty */
    }
    if (res.status === 401 && url !== '/api/login') {
      showLogin();
      throw Object.assign(new Error('Session expired — sign in again'), { status: 401 });
    }
    if (!res.ok) throw Object.assign(new Error((data && data.error) || `Request failed (${res.status})`), { status: res.status, data });
    return data;
  }

  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => (t.hidden = true), 2200);
  }

  async function copy(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = el('textarea', { style: 'position:fixed;opacity:0' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast('Copied');
  }

  // ---------------------------------------------------------------------------
  // Auth
  // ---------------------------------------------------------------------------
  function showLogin() {
    $('#app').hidden = true;
    $('#login').hidden = false;
    closeStream();
    setTimeout(() => $('#login-password').focus(), 30);
  }

  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('button', e.target);
    $('#login-error').textContent = '';
    btn.disabled = true;
    try {
      await api('POST', '/api/login', { password: $('#login-password').value });
      $('#login-password').value = '';
      await boot();
    } catch (err) {
      $('#login-error').textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });

  $('#logout').addEventListener('click', async () => {
    await api('POST', '/api/logout').catch(() => {});
    showLogin();
  });

  async function boot() {
    try {
      const me = await api('GET', '/api/me');
      STEPS = me.steps;
    } catch {
      return showLogin();
    }
    $('#login').hidden = true;
    $('#app').hidden = false;
    route();
    refreshBadge();
  }

  // ---------------------------------------------------------------------------
  // Router
  // ---------------------------------------------------------------------------
  function route() {
    const hash = location.hash || '#/deploy';
    const [, view, id] = hash.split('/');
    closeStream();
    clearInterval(historyTimer);
    $$('.view').forEach((v) => (v.hidden = true));
    window.scrollTo(0, 0);
    $$('.nav a').forEach((a) => a.classList.toggle('active', a.dataset.nav === (view === 'job' ? 'history' : view)));
    if (view === 'job' && id) return showJob(id);
    if (view === 'history') return showHistory();
    $('#view-deploy').hidden = false;
    updateSummary();
  }
  window.addEventListener('hashchange', route);

  async function refreshBadge() {
    try {
      const jobs = await api('GET', '/api/jobs');
      const n = jobs.filter((j) => j.status === 'running').length;
      const b = $('#running-badge');
      b.hidden = n === 0;
      b.textContent = `${n} live`;
    } catch {
      /* ignore */
    }
  }
  setInterval(() => !$('#app').hidden && refreshBadge(), 15000);

  // ---------------------------------------------------------------------------
  // Deploy form
  // ---------------------------------------------------------------------------
  const form = $('#deploy-form');
  const SAVE_KEY = 'dn-control-form';
  const SECRET = ['password', 'adminPassword', 'cfToken', 'smtpPassword'];

  const TZ = ['Asia/Kolkata', 'Asia/Singapore', 'Asia/Dubai', 'Asia/Tokyo', 'Europe/London', 'Europe/Berlin', 'Europe/Amsterdam', 'America/New_York', 'America/Chicago', 'America/Los_Angeles', 'Australia/Sydney', 'UTC'];
  let tzList = TZ;
  try {
    tzList = [...new Set([...TZ, ...Intl.supportedValuesOf('timeZone')])];
  } catch {
    /* older browser */
  }
  $('#tz-list').append(...tzList.map((z) => el('option', { value: z })));

  function formValues() {
    const v = {};
    for (const input of form.elements) {
      if (!input.name) continue;
      v[input.name] = input.type === 'checkbox' ? input.checked : input.value.trim();
    }
    if (typeof v.password === 'string') v.password = form.elements.password.value; // keep spaces in passwords
    if (typeof v.adminPassword === 'string') v.adminPassword = form.elements.adminPassword.value;
    if (typeof v.smtpPassword === 'string') v.smtpPassword = form.elements.smtpPassword.value;
    return v;
  }

  function fillForm(values) {
    for (const [k, val] of Object.entries(values || {})) {
      const input = form.elements[k];
      if (!input || SECRET.includes(k)) continue;
      if (input.type === 'checkbox') input.checked = Boolean(val);
      else if (val != null) input.value = val;
    }
    updateSummary();
  }

  try {
    fillForm(JSON.parse(localStorage.getItem(SAVE_KEY) || '{}'));
  } catch {
    /* storage unavailable */
  }

  function saveForm() {
    try {
      const v = formValues();
      SECRET.forEach((k) => delete v[k]);
      localStorage.setItem(SAVE_KEY, JSON.stringify(v));
    } catch {
      /* storage unavailable */
    }
  }

  function clearErrors() {
    $$('[aria-invalid]', form).forEach((i) => i.removeAttribute('aria-invalid'));
    $$('.field-error', form).forEach((e) => e.remove());
    $('#deploy-error').textContent = '';
  }

  function showFieldErrors(fields = {}) {
    let first = null;
    for (const [name, msg] of Object.entries(fields)) {
      const input = form.elements[name];
      if (!input) continue;
      input.setAttribute('aria-invalid', 'true');
      const field = input.closest('.field');
      if (field) field.append(el('small', { class: 'field-error' }, msg));
      if (!first) first = input;
      if (input.closest('details')) input.closest('details').open = true;
    }
    if (first) first.focus({ preventScroll: false });
  }

  function updateSummary() {
    const v = formValues();
    const host = v.host || '<VPS IP>';
    const ssl = v.ssl && v.panelFqdn;
    const panelUrl = `${ssl ? 'https' : 'http'}://${v.panelFqdn || host}`;
    const node = v.nodeFqdn || v.panelFqdn || host;
    $('#panel-url-hint').textContent = v.panelFqdn ? `Panel URL: ${panelUrl}` : 'Empty = panel on http://<VPS IP>';
    $('#dns-line').hidden = !(v.cfToken && (v.panelFqdn || v.nodeFqdn));
    $('#mail-line').hidden = !v.smtpHost;
    if (v.smtpHost) $('#mail-line').textContent = `Email via ${v.smtpHost}`;
    $('#ssl-line').textContent = ssl ? `Let's Encrypt SSL for ${v.panelFqdn}${v.nodeFqdn && v.nodeFqdn !== v.panelFqdn ? ` and ${v.nodeFqdn}` : ''}` : v.panelFqdn ? `Panel over HTTP on ${v.panelFqdn}` : 'Panel over HTTP on the VPS IP';
    const sum = $('#summary');
    sum.replaceChildren();
    const rows = [
      ['panel', panelUrl],
      ['node', `${ssl ? 'https' : 'http'}://${node}:8080`],
      ['admin', v.adminUsername || 'admin'],
      ['ports', `${v.portStart || 25565}–${v.portEnd || 25600}`],
      ['location', v.locationShort || 'in-1'],
      ['dns', v.panelFqdn || v.nodeFqdn ? (v.cfToken ? 'Cloudflare (auto)' : 'you point it') : '—'],
    ];
    for (const [k, val] of rows) sum.append(el('dt', {}, k), el('dd', {}, val));
  }

  // Turn HTTPS on automatically the first time a domain is entered (unless the user changed it themselves).
  let sslTouched = false;
  form.elements.ssl.addEventListener('change', () => (sslTouched = true));
  let hadDomain = Boolean(form.elements.panelFqdn.value.trim());
  form.elements.panelFqdn.addEventListener('input', () => {
    const has = Boolean(form.elements.panelFqdn.value.trim());
    if (has && !hadDomain && !sslTouched) form.elements.ssl.checked = true;
    if (!has && !sslTouched) form.elements.ssl.checked = false;
    hadDomain = has;
  });

  form.addEventListener('input', (e) => {
    if (e.target.hasAttribute('aria-invalid')) {
      e.target.removeAttribute('aria-invalid');
      const err = e.target.closest('.field') && $('.field-error', e.target.closest('.field'));
      if (err) err.remove();
    }
    updateSummary();
    saveForm();
  });
  form.addEventListener('change', () => {
    updateSummary();
    saveForm();
  });

  $$('[data-toggle-pw]').forEach((b) =>
    b.addEventListener('click', () => {
      const input = $('input', b.parentElement);
      input.type = input.type === 'password' ? 'text' : 'password';
    })
  );

  $$('[data-gen-pw]').forEach((b) =>
    b.addEventListener('click', () => {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
      let pw = '';
      do {
        const arr = crypto.getRandomValues(new Uint32Array(16));
        pw = [...arr].map((n) => chars[n % chars.length]).join('');
      } while (!(/[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw)));
      const input = $('input', b.parentElement);
      input.value = pw;
      input.type = 'text';
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })
  );

  function busy(btn, on, label) {
    if (on) {
      btn.dataset.html = btn.innerHTML;
      btn.disabled = true;
      btn.innerHTML = '';
      btn.append(el('span', { class: 'spinner' }), label);
    } else {
      btn.disabled = false;
      if (btn.dataset.html) btn.innerHTML = btn.dataset.html;
    }
  }

  $('#test-btn').addEventListener('click', async () => {
    clearErrors();
    const btn = $('#test-btn');
    const box = $('#probe');
    const v = formValues();
    busy(btn, true, 'Connecting…');
    box.hidden = false;
    box.replaceChildren(el('div', { class: 'probe-head' }, el('span', { class: 'dot live' }), `Connecting to ${v.host || '…'}`));
    try {
      const r = await api('POST', '/api/test-connection', { host: v.host, sshPort: v.sshPort, username: v.username, password: v.password });
      const head = el(
        'div',
        { class: 'probe-head' },
        el('span', { class: `dot ${r.ok ? 'ok' : 'bad'}` }),
        r.ok ? 'Connected — this VPS is ready for install' : 'Connected, but fix the items marked red first'
      );
      const grid = el(
        'div',
        { class: 'probe-grid' },
        r.checks.map((c) =>
          el(
            'div',
            { class: `probe-item${c.ok ? '' : ' bad'}` },
            el('div', { class: 'k' }, el('span', { class: `dot ${c.ok ? 'ok' : 'bad'}` }), c.label),
            el('div', { class: 'v' }, c.value || '—'),
            !c.ok && c.fix ? el('div', { class: 'fix' }, c.fix) : null
          )
        )
      );
      box.replaceChildren(head, grid);
    } catch (err) {
      if (err.data && err.data.fields) {
        showFieldErrors(err.data.fields);
        box.hidden = true;
      } else {
        box.replaceChildren(el('div', { class: 'probe-error' }, el('span', { class: 'dot bad', style: 'margin-top:6px' }), err.message));
      }
    } finally {
      busy(btn, false);
    }
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearErrors();
    const v = formValues();
    const btn = $('#install-btn');
    if (!v.host || !v.password || !v.adminEmail) {
      const f = {};
      if (!v.host) f.host = 'Required';
      if (!v.password) f.password = 'Required';
      if (!v.adminEmail) f.adminEmail = 'Required';
      return showFieldErrors(f);
    }
    const target = v.panelFqdn || v.host;
    if (!confirm(`Install Pterodactyl Panel + Wings on ${v.host}?\n\nPanel: ${v.ssl && v.panelFqdn ? 'https' : 'http'}://${target}\n\nOnly run this on a fresh VPS.`)) return;
    busy(btn, true, 'Starting…');
    try {
      const r = await api('POST', '/api/install', v);
      form.elements.password.value = '';
      form.elements.adminPassword.value = '';
      form.elements.cfToken.value = '';
      form.elements.smtpPassword.value = '';
      $('#probe').hidden = true;
      location.hash = `#/job/${r.id}`;
      refreshBadge();
    } catch (err) {
      if (err.data && err.data.fields) showFieldErrors(err.data.fields);
      $('#deploy-error').textContent = err.message;
      if (err.data && err.data.jobId) {
        $('#deploy-error').append(' ', el('a', { href: `#/job/${err.data.jobId}` }, 'Open it'));
      }
    } finally {
      busy(btn, false);
    }
  });

  // ---------------------------------------------------------------------------
  // Job view
  // ---------------------------------------------------------------------------
  function closeStream() {
    if (stream && stream.timer) clearTimeout(stream.timer);
    stream = null;
    clearInterval(elapsedTimer);
  }

  function fmtDuration(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    const m = Math.floor(s / 60);
    return m ? `${m}m ${String(s % 60).padStart(2, '0')}s` : `${s}s`;
  }

  const termQueue = [];
  let termRaf = 0;
  function appendLog(entry) {
    termQueue.push(entry);
    if (!termRaf) termRaf = requestAnimationFrame(flushLog);
  }
  function flushLog() {
    termRaf = 0;
    const term = $('#terminal');
    const frag = document.createDocumentFragment();
    for (const e of termQueue.splice(0)) {
      let cls = e.type;
      if (e.type === 'out' && e.text.startsWith('→')) cls = 'arrow';
      const time = new Date(e.t).toLocaleTimeString([], { hour12: false });
      frag.append(el('div', { class: `ln ${cls}` }, el('span', { class: 'ts' }, time), e.text));
    }
    term.append(frag);
    while (term.childElementCount > 4000) term.firstElementChild.remove();
    if ($('#autoscroll').checked) term.scrollTop = term.scrollHeight;
  }

  function renderSteps(steps) {
    const list = $('#job-steps');
    list.replaceChildren(
      ...STEPS.map((s, i) => {
        const state = steps[s.id] || 'pending';
        const icon =
          state === 'done' ? ICONS.check : state === 'failed' ? ICONS.x : state === 'skipped' ? ICONS.skip : state === 'warn' ? '!' : state === 'running' ? '' : String(i + 1);
        return el(
          'li',
          { class: state, 'data-step': s.id },
          el('span', { class: 'step-icon', html: icon }),
          el('div', {}, el('div', { class: 'step-label' }, s.label), el('div', { class: 'step-hint' }, s.hint))
        );
      })
    );
  }

  function setStatus(job) {
    const pill = $('#job-status');
    const labels = { running: 'Installing', success: 'Installed', failed: 'Failed', interrupted: 'Interrupted' };
    pill.className = `pill ${job.status}`;
    pill.replaceChildren(job.status === 'running' ? el('span', { class: 'dot live' }) : '', labels[job.status] || job.status);
    clearInterval(elapsedTimer);
    const start = new Date(job.createdAt).getTime();
    const tick = () => {
      const end = job.finishedAt ? new Date(job.finishedAt).getTime() : Date.now();
      $('#job-elapsed').textContent = `${job.status === 'running' ? 'Elapsed' : 'Took'} ${fmtDuration(end - start)} · started ${new Date(job.createdAt).toLocaleString()}`;
    };
    tick();
    if (job.status === 'running') elapsedTimer = setInterval(tick, 1000);
  }

  function credRow(label, value, { secret = false, link = false } = {}) {
    if (!value) return null;
    const span = el('span', {}, secret ? '••••••••••••' : value);
    let shown = !secret;
    return el(
      'div',
      { class: 'cred' },
      el('div', { class: 'k' }, label),
      el(
        'div',
        { class: 'v' },
        link ? el('a', { href: value, target: '_blank', rel: 'noopener', style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0' }, value) : span,
        secret
          ? el('button', {
              type: 'button',
              title: 'Show',
              'aria-label': `Show ${label}`,
              html: ICONS.eye,
              onclick: () => {
                shown = !shown;
                span.textContent = shown ? value : '••••••••••••';
              },
            })
          : null,
        el('button', { type: 'button', title: 'Copy', 'aria-label': `Copy ${label}`, html: ICONS.copy, onclick: () => copy(value) })
      )
    );
  }

  function retryButton(job) {
    return el(
      'button',
      {
        class: 'btn btn-outline',
        type: 'button',
        onclick: () => {
          fillForm({ host: job.host, sshPort: job.sshPort, username: job.username, ...job.settings });
          location.hash = '#/deploy';
          setTimeout(() => form.elements.password.focus(), 50);
          toast('Settings restored — enter the root password again');
        },
      },
      'Edit & retry'
    );
  }

  function renderResult(job) {
    const box = $('#job-result');
    box.replaceChildren();
    const r = job.results || {};
    if (job.status === 'running' && job.lastReportAt) {
      const mins = Math.floor((Date.now() - Date.parse(job.lastReportAt)) / 60000);
      if (mins >= 3) {
        box.append(
          el(
            'div',
            { class: 'card glass result failed' },
            el('div', { class: 'result-head' }, el('div', {}, el('h2', {}, `No update from the VPS for ${mins} minutes`), el('p', {}, 'The installer may still be working (a large download can be quiet), or the VPS lost its connection to this site. You can check the log on the VPS:'))),
            el('div', { class: 'err-msg' }, `tail -f /var/log/dreamnodes-install-${job.id}.log`)
          )
        );
      }
    }
    if (job.status === 'success') {
      const nodeUrl = r.node_fqdn ? `${r.node_scheme || 'http'}://${r.node_fqdn}:8080` : null;
      const allText = [
        `Panel: ${r.panel_url}`,
        `Admin username: ${r.admin_user}`,
        `Admin email: ${r.admin_email}`,
        `Admin password: ${r.admin_pass}`,
        `Node: ${nodeUrl} (id ${r.node_id})`,
        `Allocations: ${r.allocations}`,
        `Database: panel / pterodactyl / ${r.db_pass}`,
      ].join('\n');
      box.append(
        el(
          'div',
          { class: 'card glass result success' },
          el(
            'div',
            { class: 'result-head' },
            el(
              'div',
              {},
              el('h2', {}, job.steps.verify === 'warn' ? 'Installed — one thing to fix' : 'Your panel is ready'),
              el(
                'p',
                {},
                job.steps.verify === 'warn'
                  ? 'Everything is installed, but it could not be reached from the internet yet. See the note below.'
                  : `Open the panel and log in — Pterodactyl ${r.panel_version || ''} with Wings ${r.wings_version || ''}, node “${job.settings.nodeName}” online with ports ${r.allocations}. You can create servers straight away.`
              )
            ),
            el(
              'div',
              { style: 'display:flex;gap:10px;flex-wrap:wrap' },
              el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => copy(allText) }, 'Copy all details'),
              el('a', { class: 'btn btn-primary', href: r.panel_url, target: '_blank', rel: 'noopener', html: `Open panel ${ICONS.ext}` })
            )
          ),
          el(
            'div',
            { class: 'creds' },
            credRow('Panel URL', r.panel_url, { link: true }),
            credRow('Admin username', r.admin_user),
            credRow('Admin email', r.admin_email),
            credRow('Admin password', r.admin_pass, { secret: true }),
            credRow('Node', nodeUrl),
            credRow('Allocations', r.allocations),
            credRow('Node size', r.node_memory ? `${Math.round(r.node_memory / 1024)} GB RAM · ${Math.round(r.node_disk / 1024)} GB disk` : null),
            credRow('DB password (pterodactyl)', r.db_pass, { secret: true })
          ),
          job.warnings && job.warnings.length ? el('ul', { class: 'warn-list' }, job.warnings.map((w) => el('li', {}, `⚠ ${w}`))) : null
        )
      );
    } else if (job.status === 'failed' || job.status === 'interrupted') {
      box.append(
        el(
          'div',
          { class: 'card glass result failed' },
          el(
            'div',
            { class: 'result-head' },
            el('div', {}, el('h2', {}, job.status === 'failed' ? 'Install stopped' : 'Install interrupted'), el('p', {}, 'The full output is below. Fix the cause and run it again.')),
            retryButton(job)
          ),
          el('div', { class: 'err-msg' }, job.error || 'Unknown error')
        )
      );
    }
  }

  async function showJob(id) {
    $('#view-job').hidden = false;
    $('#terminal').replaceChildren();
    $('#job-result').replaceChildren();
    $('#job-host').textContent = '…';
    const token = {};
    stream = token; // marks this view as active; route() clears it
    let after = 0;
    let lastStatus = null;
    let lastSteps = '';
    let first = true;

    const poll = async () => {
      if (stream !== token) return;
      let data;
      try {
        data = await api('GET', `/api/jobs/${encodeURIComponent(id)}?after=${after}`);
      } catch (err) {
        if (err.status === 404) {
          $('#job-host').textContent = 'Install not found';
          return;
        }
        if (err.status === 401) return;
        token.timer = setTimeout(poll, 4000);
        return;
      }
      if (stream !== token) return;
      const job = data.job;
      if (first) {
        $('#job-host').textContent = job.settings.panelFqdn || job.host;
        $('#job-id').textContent = `${job.username}@${job.host} · ${job.id}`;
        first = false;
      }
      data.logs.forEach(appendLog);
      if (data.logs.length) after = data.logs[data.logs.length - 1].seq;
      const stepsKey = JSON.stringify(job.steps);
      if (stepsKey !== lastSteps) {
        renderSteps(job.steps);
        lastSteps = stepsKey;
      }
      if (job.status !== lastStatus) {
        setStatus(job);
        if (lastStatus === 'running') {
          refreshBadge();
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }
        lastStatus = job.status;
      }
      renderResult(job);
      // Keep polling while running, or while log lines are still arriving.
      if (job.status === 'running' || data.logs.length >= 1000 || after < job.logSeq) {
        token.timer = setTimeout(poll, data.logs.length >= 1000 ? 50 : 2000);
      }
    };
    poll();
  }


  // ---------------------------------------------------------------------------
  // History
  // ---------------------------------------------------------------------------
  async function showHistory() {
    $('#view-history').hidden = false;
    const render = async () => {
      let jobs;
      try {
        jobs = await api('GET', '/api/jobs');
      } catch {
        return;
      }
      const list = $('#history-list');
      if (!jobs.length) {
        list.replaceChildren(
          el(
            'div',
            { class: 'card glass empty' },
            el('h3', {}, 'No installs yet'),
            el('p', {}, 'Your first one-click install will show up here.'),
            el('a', { href: '#/deploy', class: 'btn btn-primary', style: 'margin-top:8px' }, 'Start an install')
          )
        );
        return;
      }
      const labels = { running: 'Installing', success: 'Installed', failed: 'Failed', interrupted: 'Interrupted' };
      list.replaceChildren(
        ...jobs.map((j) =>
          el(
            'a',
            { class: 'card glass h-row', href: `#/job/${j.id}` },
            el('div', {}, el('div', { class: 'h-host' }, j.host), el('div', { class: 'h-sub' }, j.panelDomain || 'IP-only panel')),
            el('div', { class: 'h-url' }, j.panelUrl || (j.status === 'running' ? `step: ${j.currentStep || 'starting'}` : j.error || '—')),
            el('div', { class: 'h-date' }, new Date(j.createdAt).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })),
            el('div', {}, el('span', { class: `pill ${j.status}` }, j.status === 'running' ? el('span', { class: 'dot live' }) : '', labels[j.status] || j.status))
          )
        )
      );
    };
    await render();
    historyTimer = setInterval(render, 8000);
  }

  boot();
})();
