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
  let ME = { who: 'a', role: 'owner', name: null };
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

  // ---- saved logins (Credentials page), shared by every page ----
  let CRED = null;
  async function loadCreds(force) {
    if (!CRED || force) {
      try {
        CRED = await api('GET', '/api/credentials');
      } catch {
        CRED = CRED || { servers: [], nodes: [], cloudflare: null };
      }
    }
    return CRED;
  }
  const credOf = (ref) => ((CRED && CRED.servers) || []).find((x) => x.ref === ref) || null;
  const ROLE_GROUP = { shield: 'Magic Transit / DDoS protection VPS', node: 'Nodes', panel: 'Panel' };
  function credSelect(name, selected, attrs = {}, prefer = null) {
    const list = (CRED && CRED.servers) || [];
    const opt = (x) => el('option', { value: x.ref, selected: x.ref === selected }, `${x.name} · ${x.host}`);
    const first = prefer ? list.filter((x) => (x.roles || []).includes(prefer)) : [];
    const rest = prefer ? list.filter((x) => !(x.roles || []).includes(prefer)) : list;
    return el(
      'select',
      { name, ...attrs },
      el('option', { value: '' }, list.length ? 'Pick a saved server…' : 'No saved servers: add one on the Credentials page'),
      prefer && first.length ? el('optgroup', { label: ROLE_GROUP[prefer] }, first.map(opt)) : null,
      prefer && first.length && rest.length ? el('optgroup', { label: 'Other saved servers' }, rest.map(opt)) : rest.map(opt)
    );
  }
  const credHint = (text) => el('span', {}, text ? `${text} ` : '', 'Logins live on the ', el('a', { href: '#/credentials' }, 'Credentials page'), '.');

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
      ME = { who: me.who || 'a', role: me.role || 'owner', name: me.name };
      document.body.classList.toggle('partner-mode', ME.role === 'partner');
    } catch {
      return showLogin();
    }
    $('#login').hidden = true;
    $('#app').hidden = false;
    route();
    if (ME.role !== 'partner') {
      refreshBadge();
      showTunnelsNav();
    }
  }

  // WireGuard is retired (DreamGate only): the Tunnels page stays in the menu only while
  // something is left on it to remove.
  async function showTunnelsNav() {
    try {
      const hubs = await api('GET', '/api/wg/hubs');
      $('#nav-tunnels').hidden = !hubs.length;
      return hubs;
    } catch {
      return null;
    }
  }

  // ---------------------------------------------------------------------------
  // Router
  // ---------------------------------------------------------------------------
  function route() {
    const hash = ME.role === 'partner' ? '#/finance' : location.hash || '#/deploy';
    const [, view, id] = hash.split('/');
    closeStream();
    clearInterval(historyTimer);
    if (typeof stopConsoles === 'function') stopConsoles();
    if (typeof dgStopConsoles === 'function') dgStopConsoles();
    $$('.view').forEach((v) => (v.hidden = true));
    window.scrollTo(0, 0);
    $$('.nav a').forEach((a) => a.classList.toggle('active', a.dataset.nav === (view === 'job' ? 'history' : view)));
    if (view === 'job' && id) return showJob(id);
    if (view === 'history') return showHistory();
    if (view === 'protection') return showProtection();
    if (view === 'credentials') return showCredentials();
    if (view === 'tunnels') return showTunnels();
    if (view === 'gateway') return showGateways();
    if (view === 'guide') return showGuide();
    if (view === 'finance') return showFinance();
    $('#view-deploy').hidden = false;
    loadCreds(true).then(() => {
      const sel = $('#deploy-server');
      const cur = sel.value || (() => { try { return JSON.parse(localStorage.getItem(SAVE_KEY) || '{}').credRef; } catch { return ''; } })();
      sel.replaceChildren(...credSelect('x', cur).children);
      updateSummary();
    });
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
  setInterval(() => !$('#app').hidden && ME.role !== 'partner' && refreshBadge(), 15000);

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
    const host = (credOf(v.credRef) || {}).host || '<VPS IP>';
    const ssl = v.ssl && v.panelFqdn;
    const panelUrl = `${ssl ? 'https' : 'http'}://${v.panelFqdn || host}`;
    const node = v.nodeFqdn || v.panelFqdn || host;
    $('#panel-url-hint').textContent = v.panelFqdn ? `Panel URL: ${panelUrl}` : 'Empty = panel on http://<VPS IP>';
    const cf = Boolean(CRED && CRED.cloudflare);
    $('#dns-line').hidden = !(cf && (v.panelFqdn || v.nodeFqdn));
    $('#cf-status').replaceChildren(
      cf
        ? el('span', {}, `DNS: the Cloudflare token from Credentials (${CRED.cloudflare.token}) creates the A records for you.`)
        : el('span', {}, 'No Cloudflare token saved: point the A record at the VPS yourself (DNS only, grey cloud), or add a token on the ', el('a', { href: '#/credentials' }, 'Credentials page'), '.')
    );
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
      ['dns', v.panelFqdn || v.nodeFqdn ? (cf ? 'Cloudflare (auto)' : 'you point it') : '—'],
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
    if (!v.credRef) {
      busy(btn, false);
      box.hidden = true;
      return showFieldErrors({ credRef: 'Pick the VPS (add it on the Credentials page first)' });
    }
    box.replaceChildren(el('div', { class: 'probe-head' }, el('span', { class: 'dot live' }), `Connecting to ${(credOf(v.credRef) || {}).host || '…'}`));
    try {
      const r = await api('POST', '/api/test-connection', { credRef: v.credRef });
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
    if (!v.credRef || !v.adminEmail) {
      const f = {};
      if (!v.credRef) f.credRef = 'Pick the VPS (add it on the Credentials page first)';
      if (!v.adminEmail) f.adminEmail = 'Required';
      return showFieldErrors(f);
    }
    const vpsHost = (credOf(v.credRef) || {}).host;
    const target = v.panelFqdn || vpsHost;
    if (!confirm(`Install Pterodactyl Panel + Wings on ${vpsHost}?\n\nPanel: ${v.ssl && v.panelFqdn ? 'https' : 'http'}://${target}\n\nOnly run this on a fresh VPS.`)) return;
    busy(btn, true, 'Starting…');
    try {
      const r = await api('POST', '/api/install', v);
      form.elements.adminPassword.value = '';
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
          const saved = ((CRED && CRED.servers) || []).find((x) => x.host === job.host);
          fillForm({ ...job.settings, credRef: saved ? saved.ref : '' });
          location.hash = '#/deploy';
          toast(saved ? 'Settings restored' : `Settings restored — add ${job.host} on the Credentials page, then pick it`);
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

  // ---------------------------------------------------------------------------
  // WireGuard tunnels
  // ---------------------------------------------------------------------------
  let wgHubs = [];
  let wgStatus = {};
  let wgOpen = null; // which inline form is open: 'hub' | `node:<hubId>` | `edit:<nodeId>`
  let wgBusy = false;

  function fmtBytes(n) {
    if (!n) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
  }
  function fmtAgo(s) {
    if (s == null) return 'never';
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    return `${Math.floor(s / 3600)}h ago`;
  }

  // The activity box of whichever page is showing (tunnels and DreamGate each have one).
  function wgActivity(title, lines, state) {
    const box = $('.view:not([hidden]) .activity') || $('#wg-activity');
    box.hidden = false;
    $('.act-title', box).replaceChildren(state === 'busy' ? el('span', { class: 'dot live', style: 'margin-right:8px' }) : '', title);
    const log = $('.act-log', box);
    log.replaceChildren(
      ...lines.map((l) => el('div', { class: `ln ${/^(ERROR|WARNING)/.test(l) ? 'error' : l.startsWith('→') ? 'arrow' : 'info'}` }, l))
    );
    log.scrollTop = log.scrollHeight;
  }
  $$('.act-close').forEach((b) => b.addEventListener('click', () => (b.closest('.activity').hidden = true)));

  async function wgRun(title, method, url, body) {
    if (wgBusy) return null;
    wgBusy = true;
    const started = Date.now();
    const opId = `op-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    let live = [];
    let polling = true;
    const show = () =>
      wgActivity(
        `${title} — ${fmtDuration(Date.now() - started)}`,
        live.length ? live : ['Connecting to the server …'],
        'busy'
      );
    show();
    const tick = setInterval(show, 1000);
    // Live output while the request runs
    (async () => {
      while (polling) {
        await new Promise((r) => setTimeout(r, 1000));
        if (!polling) break;
        try {
          const op = await fetch(`/api/wg/ops/${opId}`, { credentials: 'same-origin' }).then((r) => r.json());
          if (polling && op && Array.isArray(op.lines) && op.lines.length) live = op.lines;
        } catch {
          /* keep waiting */
        }
      }
    })();
    try {
      const res = await fetch(url, {
        method,
        headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), 'x-op-id': opId },
        body: body ? JSON.stringify(body) : undefined,
        credentials: 'same-origin',
      });
      const data = await res.json().catch(() => ({ ok: false, error: `Request failed (${res.status})`, log: [] }));
      if (res.status === 401) showLogin();
      polling = false;
      clearInterval(tick);
      const lines = [...(data.log || [])];
      if (!data.ok) lines.push(`ERROR: ${data.error}`);
      wgActivity(`${title} — ${data.ok ? 'done' : 'failed'} in ${fmtDuration(Date.now() - started)}`, lines, data.ok ? 'ok' : 'bad');
      fetch(`/api/wg/ops/${opId}`, { method: 'DELETE', credentials: 'same-origin' }).catch(() => {});
      return data;
    } catch (e) {
      polling = false;
      clearInterval(tick);
      wgActivity(`${title} — failed`, [...live, `ERROR: ${e.message}`], 'bad');
      return null;
    } finally {
      wgBusy = false;
    }
  }

  // ---- scan report ----
  function issueClass(level) {
    return { block: 'bad', warn: 'warn', info: 'info', ok: 'good' }[level] || 'info';
  }

  function renderScan(r, title) {
    const issues = el(
      'ul',
      { class: 'issues' },
      r.issues.map((i) => el('li', { class: issueClass(i.level) }, el('b', {}, { block: 'Blocks setup', warn: 'Warning', info: 'Note', ok: 'OK' }[i.level] || i.level), ' ', i.text))
    );
    const tunnels = r.tunnels.length
      ? r.tunnels.map((t) =>
          el(
            'div',
            { class: 'scan-tunnel' },
            el(
              'div',
              { class: 'scan-tunnel-head' },
              el('b', { class: 'mono' }, t.name),
              el('span', { class: `chip${t.managed ? ' main' : ''}` }, t.managed ? `DreamNodes ${t.role || ''}` : 'other setup'),
              el('span', { class: `chip${t.up ? '' : ' used'}` }, t.up ? 'up' : 'down'),
              t.listenPort ? el('span', { class: 'chip' }, `UDP ${t.listenPort}`) : null,
              t.addresses.length ? el('span', { class: 'chip' }, t.addresses.join(', ')) : null,
              t.fwmark ? el('span', { class: 'chip' }, `fwmark ${t.fwmark}`) : null,
              t.service ? el('span', { class: 'chip' }, `service ${t.service}`) : null
            ),
            t.peers.length
              ? el(
                  'table',
                  { class: 'nodes compact' },
                  el('thead', {}, el('tr', {}, ['Peer', 'Endpoint', 'Allowed IPs', 'Last handshake', 'Traffic'].map((h) => el('th', {}, h)))),
                  el(
                    'tbody',
                    {},
                    t.peers.map((p) =>
                      el(
                        'tr',
                        {},
                        el('td', { class: 'mono' }, p.nodeName ? `${p.nodeName} (${p.publicKey})` : p.publicKey),
                        el('td', { class: 'mono' }, p.endpoint || '—'),
                        el('td', { class: 'mono' }, p.allowedIps.join(', ') || '—'),
                        el('td', {}, el('span', { class: 'status-cell' }, el('span', { class: `dot ${p.online ? 'ok' : 'bad'}` }), fmtAgo(p.lastHandshakeSecs))),
                        el('td', { class: 'mono' }, `↓ ${fmtBytes(p.rx)} ↑ ${fmtBytes(p.tx)}`)
                      )
                    )
                  )
                )
              : el('p', { class: 'muted small' }, 'No peers.')
          )
        )
      : [el('p', { class: 'muted small' }, 'No WireGuard tunnels on this server.')];

    const fwd = r.forwards.length
      ? el(
          'table',
          { class: 'nodes compact' },
          el('thead', {}, el('tr', {}, ['Public side', 'Goes to', 'Through', 'Set up by'].map((h) => el('th', {}, h)))),
          el(
            'tbody',
            {},
            r.forwards.map((f) =>
              el(
                'tr',
                { title: f.raw },
                el('td', { class: 'mono' }, `${f.publicIp}${f.ports !== 'all' ? `:${f.ports}` : ' (all ports)'} ${f.proto !== 'all' ? f.proto.toUpperCase() : ''}`),
                el('td', { class: 'mono' }, f.nodeName ? `${f.nodeName} · ${f.to}` : f.to),
                el(
                  'td',
                  {},
                  f.route.via === 'internet'
                    ? 'the internet'
                    : el('span', { class: 'status-cell' }, f.route.endpoint != null ? el('span', { class: `dot ${f.route.online ? 'ok' : 'bad'}` }) : '', `${f.route.via}${f.route.endpoint ? ` → ${f.route.endpoint}` : ''}`)
                ),
                el('td', {}, f.managed ? 'DreamNodes' : 'other setup')
              )
            )
          )
        )
      : el('p', { class: 'muted small' }, 'No port forwards.');

    return el(
      'div',
      { class: 'scan' },
      el(
        'div',
        { class: 'scan-head' },
        el('h3', {}, title || `Scan of ${r.host}`),
        el('span', { class: `pill ${r.blocked ? 'failed' : 'success'}` }, r.blocked ? 'clash found' : 'ready')
      ),
      el(
        'div',
        { class: 'hub-meta' },
        el('span', {}, 'OS ', el('b', {}, r.os)),
        el('span', {}, 'Kernel ', el('b', {}, r.kernel)),
        el('span', {}, 'WireGuard tools ', el('b', {}, r.wireguardTools ? 'installed' : 'not installed')),
        el('span', {}, 'IP forwarding ', el('b', {}, r.ipForward ? 'on' : 'off')),
        el('span', {}, 'Firewall ', el('b', {}, r.firewall)),
        el('span', {}, 'UDP ports in use ', el('b', {}, r.udpPorts.join(', ') || 'none'))
      ),
      issues,
      el('h4', {}, `WireGuard tunnels (${r.tunnels.length})`),
      ...tunnels,
      el('h4', {}, `Port forwards — what goes where (${r.forwards.length})`),
      fwd,
      r.masquerade.length
        ? el('p', { class: 'muted small' }, `Address translation (SNAT/MASQUERADE): ${r.masquerade.map((m) => `${m.outIf ? `out via ${m.outIf}` : ''}${m.src ? ` from ${m.src}` : ''}${m.toSource ? ` as ${m.toSource}` : ''}`.trim() || m.raw).join(' · ')}`)
        : null,
      r.nftRules.length ? el('details', { class: 'advanced' }, el('summary', {}, `nftables NAT rules (${r.nftRules.length})`), el('pre', { class: 'mono small' }, r.nftRules.join('\n'))) : null,
      el('details', { class: 'advanced' }, el('summary', {}, 'Routing rules'), el('pre', { class: 'mono small' }, r.rules.join('\n')))
    );
  }

  // ---- live console ----
  const wgConsoles = {};
  function stopConsoles() {
    for (const c of Object.values(wgConsoles)) {
      clearTimeout(c.timer);
      c.running = false;
    }
  }

  function getConsole(hub) {
    if (wgConsoles[hub.id]) return wgConsoles[hub.id];
    const log = el('div', { class: 'terminal mono console-log', role: 'log' });
    const bar = el('div', { class: 'console-bar' });
    const c = { running: false, prev: null, since: Math.floor(Date.now() / 1000) - 600, timer: null };
    const toggle = el('button', { class: 'btn btn-ghost btn-sm', type: 'button' }, 'Pause');
    const line = (cls, text) => {
      log.append(el('div', { class: `ln ${cls}` }, el('span', { class: 'ts' }, new Date().toLocaleTimeString([], { hour12: false })), text));
      while (log.childElementCount > 1500) log.firstElementChild.remove();
      log.scrollTop = log.scrollHeight;
    };
    const poll = async () => {
      if (!c.running) return;
      try {
        const r = await fetch(`/api/wg/hubs/${hub.id}/console?since=${c.since}`, { credentials: 'same-origin' }).then((x) => x.json());
        if (!r.ok) throw new Error(r.error || 'unknown error');
        const s = r.result;
        const p = c.prev;
        if (!p) {
          const on = s.peers.filter((x) => x.online).length;
          line('info', `Connected to ${hub.name}: tunnel ${s.serviceActive ? 'UP' : 'DOWN'}, ${on}/${s.peers.length} node(s) online, ${s.forwards.length} forward rule(s), connections tracked ${s.conntrack.count}/${s.conntrack.max}, load ${s.load}`);
          if (!s.serviceActive) line('error', 'The tunnel service (wg-quick@dntun) is not running on the hub!');
          for (const x of s.peers) if (!x.online) line('error', `${x.name} is OFFLINE — last handshake ${fmtAgo(x.lastHandshakeSecs)}`);
        } else {
          if (p.serviceActive !== s.serviceActive) line(s.serviceActive ? 'info' : 'error', s.serviceActive ? 'Tunnel service is back UP' : 'Tunnel service went DOWN on the hub!');
          const prevPeers = Object.fromEntries(p.peers.map((x) => [x.name, x]));
          for (const x of s.peers) {
            const q = prevPeers[x.name];
            if (!q) line('info', `New peer ${x.name} appeared`);
            else if (q.online !== x.online) line(x.online ? 'info' : 'error', x.online ? `${x.name} is back ONLINE` : `${x.name} went OFFLINE — last handshake ${fmtAgo(x.lastHandshakeSecs)}`);
            else if (q.endpoint && x.endpoint && q.endpoint !== x.endpoint) line('warn', `${x.name} now connects from ${x.endpoint} (was ${q.endpoint})`);
          }
          const prevF = Object.fromEntries(p.forwards.map((f) => [`${f.publicIp}|${f.proto}|${f.ports}|${f.to}`, f]));
          for (const f of s.forwards) {
            const q = prevF[`${f.publicIp}|${f.proto}|${f.ports}|${f.to}`];
            const d = q ? f.pkts - q.pkts : 0;
            if (d > 0) line('out', `${f.publicIp}${f.ports !== 'all' ? `:${f.ports}` : ''} ${f.proto.toUpperCase()} → ${f.nodeName || f.to}: +${d} new connection${d > 1 ? 's' : ''}`);
          }
          if (s.conntrack.max && s.conntrack.count / s.conntrack.max > 0.8) line('warn', `Connection table ${Math.round((s.conntrack.count / s.conntrack.max) * 100)}% full (${s.conntrack.count}/${s.conntrack.max}) — possible attack or leak`);
        }
        for (const j of s.journal) line(/fail|error|unable/i.test(j) ? 'error' : 'arrow', `[wg-quick] ${j}`);
        for (const k of s.kernel) line(/full|dropping|error/i.test(k) ? 'error' : 'warn', `[kernel] ${k}`);
        // live status bar
        const dt = p ? Math.max(1, s.time - p.time) : 0;
        bar.replaceChildren(
          ...s.peers.map((x) => {
            const q = p && p.peers.find((y) => y.name === x.name);
            const rate = q && dt ? `↓ ${fmtBytes(Math.max(0, (x.rx - q.rx) / dt))}/s ↑ ${fmtBytes(Math.max(0, (x.tx - q.tx) / dt))}/s` : `↓ ${fmtBytes(x.rx)} ↑ ${fmtBytes(x.tx)}`;
            return el('span', { class: 'chip' }, el('span', { class: `dot ${x.online ? 'ok' : 'bad'}`, style: 'margin-right:6px' }), `${x.name} · ${rate}`);
          }),
          el('span', { class: 'chip' }, `conntrack ${s.conntrack.count}`),
          el('span', { class: 'chip' }, `load ${s.load}`)
        );
        c.prev = s;
        c.since = s.time;
      } catch (e) {
        line('error', `Could not read the hub: ${e.message}`);
      }
      if (c.running) c.timer = setTimeout(poll, 5000);
    };
    c.start = () => {
      if (c.running) return;
      c.running = true;
      toggle.textContent = 'Pause';
      poll();
    };
    c.stop = () => {
      c.running = false;
      clearTimeout(c.timer);
      toggle.textContent = 'Resume';
    };
    toggle.addEventListener('click', () => (c.running ? c.stop() : c.start()));
    c.el = el(
      'div',
      { class: 'console' },
      el(
        'div',
        { class: 'terminal-head' },
        el('span', { class: 'dot live' }),
        el('span', { class: 'small' }, `Live console — ${hub.name} (updates every 5 s)`),
        el('span', { style: 'margin-left:auto;display:flex;gap:8px' }, toggle, el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => log.replaceChildren() }, 'Clear'))
      ),
      bar,
      log
    );
    c.open = false;
    wgConsoles[hub.id] = c;
    return c;
  }

  // inspect panels and open forms survive re-renders
  const wgInspect = {};
  const wgForms = {};
  function keepForm(key, build) {
    if (!wgForms[key]) wgForms[key] = build();
    return wgForms[key];
  }
  function closeForm() {
    if (wgOpen) delete wgForms[wgOpen];
    wgOpen = null;
    renderTunnels();
  }

  async function inspectHub(hub) {
    wgInspect[hub.id] = el('div', { class: 'scan muted' }, 'Scanning the hub …');
    renderTunnels();
    const r = await wgRun(`Inspecting ${hub.name}`, 'GET', `/api/wg/hubs/${hub.id}/inspect`);
    wgInspect[hub.id] = r && r.ok ? renderScan(r.result, `Everything on ${hub.name} (${hub.host})`) : el('div', { class: 'scan' }, el('p', { class: 'field-error' }, (r && r.error) || 'Scan failed'));
    renderTunnels();
  }

  async function showTunnels() {
    $('#view-tunnels').hidden = false;
    await loadCreds(true);
    await loadTunnels();
  }

  async function loadTunnels() {
    try {
      wgHubs = await api('GET', '/api/wg/hubs');
    } catch {
      return;
    }
    if (!wgHubs.length) {
      $('#nav-tunnels').hidden = true;
      location.hash = '#/gateway';
      return;
    }
    renderTunnels();
    for (const h of wgHubs) refreshHubStatus(h.id);
  }

  async function refreshHubStatus(hubId) {
    try {
      const r = await fetch(`/api/wg/hubs/${hubId}/status`, { credentials: 'same-origin' }).then((x) => x.json());
      wgStatus[hubId] = r.ok ? r.result : { error: r.error };
    } catch (e) {
      wgStatus[hubId] = { error: e.message };
    }
    renderTunnels();
  }

  function wgField(label, input, hint) {
    return el('label', { class: 'field' }, el('span', {}, label), input, hint ? el('small', { class: 'hint' }, hint) : null);
  }
  function wgInput(name, attrs = {}) {
    return el('input', { name, autocomplete: 'off', spellcheck: 'false', ...attrs });
  }
  function wgPwInput(name) {
    const i = wgInput(name, { type: 'password', autocomplete: 'new-password' });
    const b = el('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show', html: ICONS.eye, onclick: () => (i.type = i.type === 'password' ? 'text' : 'password') });
    return el('div', { class: 'input-wrap' }, i, b);
  }
  function wgFormValues(formEl) {
    const v = {};
    for (const i of formEl.querySelectorAll('input[name],select[name]')) v[i.name] = i.type === 'checkbox' ? i.checked : i.value;
    return v;
  }
  function markErrors(formEl, fields) {
    formEl.querySelectorAll('[aria-invalid]').forEach((i) => i.removeAttribute('aria-invalid'));
    formEl.querySelectorAll('.field-error').forEach((e) => e.remove());
    for (const [name, msg] of Object.entries(fields || {})) {
      const i = formEl.querySelector(`[name="${name}"]`);
      if (!i) continue;
      i.setAttribute('aria-invalid', 'true');
      i.closest('.field').append(el('small', { class: 'field-error' }, msg));
    }
  }

  // ---- forward editor ----
  function forwardEditor(hub, forwards, currentNodeId) {
    const usedElsewhere = new Set();
    for (const n of hub.nodes) if (n.id !== currentNodeId) for (const f of n.forwards) if (f.proto === 'all') usedElsewhere.add(f.ip);
    const wrapEl = el('div', { class: 'fw-list' });
    const rows = el('div');
    const addRow = (f) => {
      const ipSel = el(
        'select',
        { name: 'fw_ip' },
        hub.publicIps.map((ip) => el('option', { value: ip }, `${ip}${ip === hub.primaryIp ? ' (main)' : ''}${usedElsewhere.has(ip) ? ' — in use' : ''}`))
      );
      ipSel.value = f.ip;
      const typeSel = el(
        'select',
        { name: 'fw_proto' },
        el('option', { value: 'all' }, 'Dedicated IP (all ports)'),
        el('option', { value: 'both' }, 'Ports — TCP + UDP'),
        el('option', { value: 'tcp' }, 'Ports — TCP'),
        el('option', { value: 'udp' }, 'Ports — UDP')
      );
      typeSel.value = f.proto;
      const from = el('input', { name: 'fw_from', type: 'number', min: 1, max: 65535, class: 'mono', value: f.from || '' , placeholder: 'from'});
      const to = el('input', { name: 'fw_to', type: 'number', min: 1, max: 65535, class: 'mono', value: f.to || '', placeholder: 'to' });
      const sync = () => {
        const all = typeSel.value === 'all';
        from.disabled = all;
        to.disabled = all;
      };
      typeSel.addEventListener('change', sync);
      sync();
      const row = el(
        'div',
        { class: 'fw-row' },
        wgField('Hub IP', ipSel),
        wgField('Type', typeSel),
        wgField('First port', from),
        wgField('Last port', to),
        el('button', { type: 'button', class: 'icon-btn', title: 'Remove', 'aria-label': 'Remove forward', html: ICONS.x, onclick: () => row.remove() })
      );
      rows.append(row);
    };
    forwards.forEach(addRow);
    const free = hub.publicIps.find((ip) => ip !== hub.primaryIp && !usedElsewhere.has(ip));
    wrapEl.append(
      rows,
      el(
        'button',
        {
          type: 'button',
          class: 'btn btn-ghost btn-sm',
          onclick: () => addRow(free ? { ip: free, proto: 'all' } : { ip: hub.primaryIp, proto: 'both', from: 25565, to: 25600 }),
        },
        '+ Add forward'
      )
    );
    wrapEl.read = () =>
      [...rows.querySelectorAll('.fw-row')].map((r) => ({
        ip: r.querySelector('[name=fw_ip]').value,
        proto: r.querySelector('[name=fw_proto]').value,
        from: Number(r.querySelector('[name=fw_from]').value),
        to: Number(r.querySelector('[name=fw_to]').value || r.querySelector('[name=fw_from]').value),
      }));
    return wrapEl;
  }

  function defaultForward(hub) {
    const used = new Set();
    for (const n of hub.nodes) for (const f of n.forwards) if (f.proto === 'all') used.add(f.ip);
    const free = hub.publicIps.find((ip) => ip !== hub.primaryIp && !used.has(ip));
    return free ? { ip: free, proto: 'all' } : { ip: hub.primaryIp, proto: 'both', from: 25565, to: 25600 };
  }

  // ---- forms ----
  async function scanInto(form, extra) {
    const v = wgFormValues(form);
    const slot = $('.scan-slot', form);
    slot.replaceChildren(el('div', { class: 'scan muted' }, 'Scanning …'));
    const r = await wgRun(`Scanning ${(credOf(v.credRef) || {}).host || 'VPS'}`, 'POST', '/api/wg/scan', { ...v, ...extra });
    if (r && r.ok) slot.replaceChildren(renderScan(r.result));
    else {
      if (r && r.fields) markErrors(form, r.fields);
      slot.replaceChildren(el('p', { class: 'field-error' }, (r && r.error) || 'Scan failed'));
    }
  }

  function hubForm() {
    const f = el(
      'form',
      { class: 'card glass hub', novalidate: true },
      el('div', { class: 'card-title' }, el('span', { class: 'num' }, 'HUB'), 'Set up the DDoS-protected VPS'),
      el(
        'p',
        { class: 'muted small', style: 'margin:-8px 0 16px' },
        'Installs WireGuard on it and turns it into the entry point for your nodes. Use a KVM VPS running Ubuntu or Debian, saved on the Credentials page.'
      ),
      el('div', { class: 'row row-2' }, wgField('Name', wgInput('name', { value: 'Protected hub' })), wgField('Server', credSelect('credRef', null, {}, 'shield'), credHint())),
      el('div', { class: 'row row-2' }, wgField('WireGuard port (UDP)', wgInput('listenPort', { type: 'number', value: 51820, class: 'mono' })), wgField('Tunnel network', wgInput('subnetOctet', { type: 'number', value: 66, min: 0, max: 255, class: 'mono' }), '10.<this>.0.0/24')),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-outline', type: 'button', onclick: () => scanInto(f, { role: 'hub' }) }, 'Scan VPS first'),
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Set up hub'),
        wgHubs.length ? el('button', { class: 'btn btn-ghost', type: 'button', onclick: closeForm }, 'Cancel') : null,
        el('span', { class: 'muted small' }, 'Setup scans automatically too and stops if anything would clash.')
      ),
      el('div', { class: 'scan-slot' })
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      const r = await wgRun(`Setting up hub ${(credOf(v.credRef) || {}).host || ''}`, 'POST', '/api/wg/hubs', v);
      if (r && r.ok) {
        delete wgForms.hub;
        wgOpen = null;
        await loadTunnels();
      } else if (r) {
        if (r.fields) markErrors(f, r.fields);
        if (r.scan) $('.scan-slot', f).replaceChildren(renderScan(r.scan));
      }
    });
    return f;
  }

  function nodeForm(hub) {
    const editor = forwardEditor(hub, [defaultForward(hub)]);
    const f = el(
      'form',
      { class: 'inline-form', novalidate: true },
      el('h3', {}, `Connect a node to ${hub.name}`),
      el('div', { class: 'row row-2' }, wgField('Node name', wgInput('name', { placeholder: 'adv1' })), wgField('Server', credSelect('credRef', null, {}, 'node'), credHint())),
      el('div', { class: 'card-title', style: 'margin:6px 0 10px;font-size:14px' }, 'Public access through the hub'),
      el(
        'div',
        { class: 'note' },
        'Dedicated IP: every port on that hub IP goes to this node (players join on that IP as usual). Ports: only the range you choose is forwarded, so one hub IP can serve several nodes. The hub\'s SSH and WireGuard ports are never forwarded.'
      ),
      editor,
      el(
        'div',
        { class: 'form-actions', style: 'margin-top:16px' },
        el('button', { class: 'btn btn-outline', type: 'button', onclick: () => scanInto(f, { role: 'node', hubId: hub.id }) }, 'Scan VPS first'),
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Connect node'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: closeForm }, 'Cancel')
      ),
      el('div', { class: 'scan-slot' })
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      const sv = credOf(v.credRef) || {};
      const body = { hubId: hub.id, name: v.name || sv.name, credRef: v.credRef, forwards: editor.read() };
      const r = await wgRun(`Connecting ${sv.host || 'node'} to ${hub.name}`, 'POST', '/api/wg/nodes', body);
      if (r && r.ok) {
        delete wgForms[`node:${hub.id}`];
        wgOpen = null;
        await loadTunnels();
      } else if (r) {
        if (r.fields) markErrors(f, r.fields);
        if (r.scan) $('.scan-slot', f).replaceChildren(renderScan(r.scan));
      }
    });
    return f;
  }

  function editForm(hub, node) {
    const editor = forwardEditor(hub, node.forwards.length ? node.forwards : [], node.id);
    const f = el(
      'form',
      { class: 'inline-form', novalidate: true },
      el('h3', {}, `Public access for ${node.name}`),
      el('div', { class: 'row row-2' }, wgField('Node name', wgInput('name', { value: node.name })), el('div')),
      editor,
      el('div', { class: 'form-actions', style: 'margin-top:16px' }, el('button', { class: 'btn btn-primary', type: 'submit' }, 'Save & apply'), el('button', { class: 'btn btn-ghost', type: 'button', onclick: closeForm }, 'Cancel'))
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await wgRun(`Updating ${node.name}`, 'PUT', `/api/wg/nodes/${node.id}`, { name: wgFormValues(f).name, forwards: editor.read() });
      if (r && r.ok) {
        delete wgForms[`edit:${node.id}`];
        wgOpen = null;
        await loadTunnels();
      } else if (r && r.fields) markErrors(f, r.fields);
    });
    return f;
  }

  // ---- render ----
  function renderTunnels() {
    const root = $('#tunnels');
    const parts = [];
    if (wgOpen === 'hub') parts.push(keepForm('hub', hubForm));
    if (!wgHubs.length && wgOpen !== 'hub') {
      parts.push(el('div', { class: 'card glass empty' }, el('h3', {}, 'No hub yet'), el('p', {}, 'Start by setting up your DDoS-protected VPS as the hub.')));
    }
    for (const hub of wgHubs) {
      const st = wgStatus[hub.id];
      const nodeSt = {};
      if (st && st.nodes) for (const n of st.nodes) nodeSt[n.id] = n;
      const usedIps = new Set();
      for (const n of hub.nodes) for (const f of n.forwards) if (f.proto === 'all') usedIps.add(f.ip);

      const pill = !st
        ? el('span', { class: 'pill' }, 'checking…')
        : st.error
          ? el('span', { class: 'pill failed', title: st.error }, 'unreachable')
          : el('span', { class: `pill ${st.up ? 'success' : 'failed'}` }, st.up ? 'tunnel up' : 'tunnel down');

      const rows = hub.nodes.map((n) => {
        const s = nodeSt[n.id];
        const status = !s
          ? el('span', { class: 'muted' }, '—')
          : el('span', { class: 'status-cell' }, el('span', { class: `dot ${s.online ? 'ok' : 'bad'}` }), s.online ? `online · ${fmtAgo(s.lastHandshakeSecs)}` : `offline · ${fmtAgo(s.lastHandshakeSecs)}`);
        const tr = el(
          'tr',
          {},
          el('td', {}, el('div', { style: 'font-weight:600' }, n.name), el('div', { class: 'mono muted' }, n.host)),
          el('td', { class: 'mono' }, n.tunnelIp),
          el('td', {}, el('div', { class: 'fw' }, n.forwardsText.length ? n.forwardsText.map((t) => el('span', {}, t)) : el('span', { class: 'muted' }, 'nothing forwarded'))),
          el('td', {}, status, s ? el('div', { class: 'muted small mono' }, `↓ ${fmtBytes(s.rx)} ↑ ${fmtBytes(s.tx)}`) : null),
          el(
            'td',
            { class: 'actions' },
            el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { wgOpen = `edit:${n.id}`; renderTunnels(); } }, 'Edit'),
            el(
              'button',
              {
                class: 'btn btn-danger btn-sm',
                type: 'button',
                onclick: async () => {
                  if (!confirm(`Remove ${n.name} (${n.host}) from the tunnel?\n\nIts forwards stop working right away.`)) return;
                  const r = await wgRun(`Removing ${n.name}`, 'DELETE', `/api/wg/nodes/${n.id}`);
                  if (r && r.ok) loadTunnels();
                },
              },
              'Remove'
            )
          )
        );
        return tr;
      });

      const card = el(
        'div',
        { class: 'card glass hub' },
        el(
          'div',
          { class: 'hub-head' },
          el(
            'div',
            {},
            el('h2', {}, hub.name, pill),
            el(
              'div',
              { class: 'hub-meta' },
              el('span', {}, 'Endpoint ', el('b', {}, hub.endpoint)),
              el('span', {}, 'Tunnel network ', el('b', {}, hub.subnet)),
              el('span', {}, 'Nodes ', el('b', {}, String(hub.nodes.length)))
            ),
            el('div', { class: 'chips' }, hub.publicIps.map((ip) => el('span', { class: `chip${ip === hub.primaryIp ? ' main' : usedIps.has(ip) ? ' used' : ''}` }, `${ip}${ip === hub.primaryIp ? ' · main' : usedIps.has(ip) ? ' · dedicated' : ' · free'}`)))
          ),
          el(
            'div',
            { class: 'hub-actions' },
            null, // connecting new nodes is retired: DreamGate only
            el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { wgStatus[hub.id] = null; renderTunnels(); refreshHubStatus(hub.id); } }, 'Refresh'),
            el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => inspectHub(hub) }, 'Inspect'),
            el(
              'button',
              {
                class: 'btn btn-ghost btn-sm',
                type: 'button',
                onclick: () => {
                  const c = getConsole(hub);
                  c.open = !c.open;
                  if (c.open) c.start();
                  else c.stop();
                  renderTunnels();
                },
              },
              wgConsoles[hub.id] && wgConsoles[hub.id].open ? 'Hide console' : 'Live console'
            ),
            hub.nodes.length
              ? null
              : el(
                  'button',
                  {
                    class: 'btn btn-danger btn-sm',
                    type: 'button',
                    onclick: async () => {
                      if (!confirm(`Remove hub ${hub.name}? WireGuard is switched off on ${hub.host}.`)) return;
                      const r = await wgRun(`Removing hub ${hub.name}`, 'DELETE', `/api/wg/hubs/${hub.id}`);
                      if (r && r.ok) loadTunnels();
                    },
                  },
                  'Remove hub'
                )
          )
        ),
        hub.nodes.length
          ? el(
              'table',
              { class: 'nodes' },
              el('thead', {}, el('tr', {}, ['Node', 'Tunnel IP', 'Public access', 'Status', ''].map((h) => el('th', {}, h)))),
              el('tbody', {}, rows)
            )
          : el('p', { class: 'muted small', style: 'margin:16px 0 0' }, 'No nodes yet. Connect your first server with “Connect node”.'),
        hub.nodes.length
          ? el(
              'div',
              { class: 'note', style: 'margin:14px 0 0' },
              'On a Pterodactyl node behind the tunnel, create its allocations on IP 0.0.0.0 (or its tunnel IP) and set the alias to the hub IP players should use.'
            )
          : null,
        wgOpen === `node:${hub.id}` ? keepForm(`node:${hub.id}`, () => nodeForm(hub)) : null,
        ...hub.nodes.filter((n) => wgOpen === `edit:${n.id}`).map((n) => keepForm(`edit:${n.id}`, () => editForm(hub, n))),
        wgInspect[hub.id]
          ? el(
              'div',
              { class: 'inline-form' },
              el('div', { style: 'display:flex;justify-content:flex-end' }, el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { delete wgInspect[hub.id]; renderTunnels(); } }, 'Close scan')),
              wgInspect[hub.id]
            )
          : null,
        wgConsoles[hub.id] && wgConsoles[hub.id].open ? wgConsoles[hub.id].el : null
      );
      parts.push(card);
    }
    root.replaceChildren(...parts);
  }

  $('#add-hub-btn').addEventListener('click', () => {
    wgOpen = 'hub';
    renderTunnels();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  // ---------------------------------------------------------------------------
  // DreamGate
  // ---------------------------------------------------------------------------
  let dgData = { latest: '', gateways: [] };
  const dgState = {}; // gwId -> state | { error }
  let dgOpen = null; // 'add' | `route:<gwId>` | `edit:<gwId>:<routeKey>`
  const dgForms = {};
  const dgConsoles = {};

  const dgKey = (r) => `${r.ip || '*'}|${r.port || '*'}|${r.host || '*'}`;

  function dgStopConsoles() {
    for (const c of Object.values(dgConsoles)) {
      clearTimeout(c.timer);
      c.running = false;
    }
  }

  const dgIsRange = (p) => typeof p === 'string' && /\d-\d/.test(p);
  const dgPortLabel = (p) => String(p).replace('-', '–');
  /** The address players type for a route, e.g. "survival.x", "2.27.157.201:25570", "…:25500–40000". */
  function dgJoinAddress(gw, st, r) {
    const mainPort = (st && st.config && st.config.listenPort) || 25565;
    const ip = r.ip || (gw.hubIps && gw.hubIps[0]) || gw.host;
    const withPort = (h) => (r.port ? (r.port === 25565 ? h : `${h}:${dgPortLabel(r.port)}`) : mainPort === 25565 ? h : `${h}:${mainPort}`);
    if (r.host && r.host.startsWith('*.')) return withPort(`anything${r.host.slice(1)}`);
    if (r.host) return withPort(r.host);
    return withPort(ip);
  }
  function dgJoinNote(r) {
    const of = r.ip ? ` of ${r.ip}` : '';
    const tcp = (r.mode === 'any' ? '; other TCP (web maps, Votifier…) too' : '') + (r.udp ? '; UDP (Bedrock, voice chat) too' : '');
    if (r.host && r.port) return `only this domain on ${dgIsRange(r.port) ? 'these ports' : `port ${r.port}`}${of}`;
    if (r.host) return r.ip ? `this domain, on ${r.ip}` : 'this domain, on any DreamGate port';
    if (dgIsRange(r.port)) return `any port in the range${of}${r.samePort ? ' → the same port on the server' : ''}${tcp}`;
    return `any domain or IP on port ${r.port}${of}${tcp}`;
  }
  /** Ports from the form: "25570" -> 25570, "25500 - 40000" -> "25500-40000". */
  function dgParsePort(v) {
    const t = String(v || '').replace(/\s/g, '').replace('–', '-');
    return /^\d+$/.test(t) ? Number(t) : t || null;
  }
  const dgSamePort = (backend) => /^[0-9.]+$/.test(String(backend || '').trim());

  async function showGateways() {
    $('#view-gateway').hidden = false;
    await loadCreds(true);
    try {
      wgHubs = await api('GET', '/api/wg/hubs'); // hubs can be picked as the gateway server
    } catch {
      /* the add form still works with a root password */
    }
    await loadGateways();
  }

  async function loadGateways() {
    try {
      dgData = await api('GET', '/api/dg/gateways');
    } catch {
      return;
    }
    if (!dgData.gateways.length && dgOpen === null) dgOpen = 'add';
    renderGateways();
    for (const g of dgData.gateways) refreshGateway(g.id);
  }

  async function refreshGateway(id) {
    try {
      const r = await fetch(`/api/dg/gateways/${id}/state`, { credentials: 'same-origin' }).then((x) => x.json());
      dgState[id] = r.ok ? r.result : { error: r.error };
    } catch (e) {
      dgState[id] = { error: e.message };
    }
    renderGateways();
  }

  function dgKeepForm(key, build) {
    if (!dgForms[key]) dgForms[key] = build();
    return dgForms[key];
  }
  function dgCloseForm() {
    if (dgOpen) delete dgForms[dgOpen];
    dgOpen = null;
    renderGateways();
  }

  // ---- add gateway ----
  function gatewayForm() {
    const source = credSelect('source', null, {}, 'shield');
    const credsRow = el('p', { class: 'muted small' }, credHint('Pick the protected VPS.'));
    const f = el(
      'form',
      { class: 'card glass hub', novalidate: true },
      el('div', { class: 'card-title' }, el('span', { class: 'num' }, 'GATE'), 'Add the protected VPS players connect to'),
      el(
        'p',
        { class: 'muted small', style: 'margin:-8px 0 16px' },
        'Installs DreamGate on it (Node.js + a systemd service). If DreamGate is already installed there, it is connected as it is, without any changes.'
      ),
      el('div', { class: 'row row-2' }, wgField('Name', wgInput('name', { value: 'DreamGate' })), wgField('Server', source)),
      credsRow,
      el(
        'div',
        { class: 'row row-2' },
        wgField(
          'Main player port',
          wgInput('listenPort', { type: 'number', value: 25565, min: 1, max: 65535, class: 'mono' }),
          'The port players use when they join with just a domain. If something on that VPS already uses 25565 (e.g. Velocity), pick another one such as 25588. You can add more ports later with port routes.'
        ),
        el('div')
      ),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Add gateway'),
        dgData.gateways.length ? el('button', { class: 'btn btn-ghost', type: 'button', onclick: dgCloseForm }, 'Cancel') : null
      )
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      if (!v.source) return markErrors(f, { source: 'Pick the protected VPS (add it on the Credentials page first)' });
      // a tunnel hub keeps its hub link; anything else uses the saved login
      const body = v.source.startsWith('hub:') ? { name: v.name, hubId: v.source.slice(4), listenPort: v.listenPort } : { name: v.name, credRef: v.source, listenPort: v.listenPort };
      const r = await wgRun(`Adding gateway ${(credOf(v.source) || {}).host || ''}`, 'POST', '/api/dg/gateways', body);
      if (r && r.ok) {
        delete dgForms.add;
        dgOpen = null;
        await loadGateways();
      } else if (r && r.fields) markErrors(f, r.fields);
    });
    return f;
  }

  // ---- add / edit route ----
  function routeForm(gw, existing) {
    const st = dgState[gw.id] || {};
    const ips = [...new Set([...(gw.hubIps || []), ...(st.ips || [])])];
    const ipSel = el('select', { name: 'ip' }, el('option', { value: '' }, 'Any IP of this VPS'), ips.map((ip) => el('option', { value: ip }, ip)));
    if (existing && existing.ip) {
      if (!ips.includes(existing.ip)) ipSel.append(el('option', { value: existing.ip }, existing.ip));
      ipSel.value = existing.ip;
    }
    const proxy = el('input', { type: 'checkbox', name: 'proxyProtocol', checked: existing ? existing.proxyProtocol : true });
    const proxyHint = el('small', { class: 'hint' });
    let proxyTouched = Boolean(existing);
    proxy.addEventListener('change', () => (proxyTouched = true));
    const modeSel = el(
      'select',
      { name: 'mode' },
      el('option', { value: 'minecraft' }, 'Minecraft only'),
      el('option', { value: 'any' }, 'Minecraft + any other TCP (web maps, Votifier, plugin APIs)')
    );
    modeSel.value = existing && existing.mode === 'any' ? 'any' : 'minecraft';
    const udpBox = el('input', { type: 'checkbox', name: 'udp', checked: Boolean(existing && existing.udp) });
    const udpHint = el('small', { class: 'hint' });
    const bedrockIp = el('input', { type: 'checkbox', name: 'udpProxyProtocol', checked: Boolean(existing && existing.udpProxyProtocol) });
    const bedrockHint = el('small', { class: 'hint' });
    const bedrockRow = el(
      'label',
      { class: 'field' },
      el('span', {}, 'Bedrock real IP'),
      el('span', { class: 'check', style: 'display:flex;gap:8px;align-items:center;min-height:40px' }, bedrockIp, 'Send Bedrock players\' real IP to Geyser'),
      bedrockHint
    );
    const preview = el('div', { class: 'note mono', style: 'margin:4px 0 0' });
    const fwHint = el('small', { class: 'hint' });
    const f = el(
      'form',
      { class: 'inline-form', novalidate: true },
      el('h3', {}, existing ? `Edit route “${existing.name}”` : `Add a route to ${gw.name}`),
      el(
        'p',
        { class: 'muted small', style: 'margin:-4px 0 14px' },
        'Match players by domain, by port, or both. Leave the domain empty to send everyone who joins on that port to this server.'
      ),
      el(
        'div',
        { class: 'row row-3' },
        wgField('Name', wgInput('name', { value: existing ? existing.name : '', placeholder: 'Survival' })),
        wgField('Domain (optional)', wgInput('host', { class: 'mono', value: existing ? existing.host || '' : '', placeholder: 'survival.dreamnodes.cloud' }), 'Or *.mc.example.com for every subdomain.'),
        wgField('Port or range (optional)', wgInput('port', { class: 'mono', inputmode: 'numeric', value: existing ? existing.port || '' : '', placeholder: '25570 or 25500-40000' }), fwHint)
      ),
      el(
        'div',
        { class: 'row row-3' },
        wgField('Players connect to IP', ipSel, 'Only matters if this VPS has more than one IP.'),
        wgField('Send them to server', wgInput('backend', { class: 'mono', value: existing ? existing.backend : '', placeholder: '34.131.69.55:25565 or 34.131.69.55' }), 'ip:port — or just the IP to send each player to the same port they joined on.'),
        el(
          'label',
          { class: 'field' },
          el('span', {}, 'Java real IP'),
          el('span', { class: 'check', style: 'display:flex;gap:8px;align-items:center;min-height:40px' }, proxy, 'Send it to the server (PROXY protocol)'),
          proxyHint
        )
      ),
      el(
        'div',
        { class: 'row row-2' },
        wgField('Traffic', modeSel, 'For a whole hosting port range, pick the second option so customers\' web maps, Votifier and plugin ports work too.'),
        el(
          'label',
          { class: 'field' },
          el('span', {}, 'UDP'),
          el('span', { class: 'check', style: 'display:flex;gap:8px;align-items:center;min-height:40px' }, udpBox, 'Also forward UDP (Bedrock/Geyser, Simple Voice Chat)'),
          udpHint
        )
      ),
      el('div', { class: 'row row-2' }, bedrockRow, el('div')),
      preview,
      el(
        'div',
        { class: 'form-actions', style: 'margin-top:16px' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, existing ? 'Save route' : 'Add route'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: dgCloseForm }, 'Cancel')
      )
    );
    const update = () => {
      const v = wgFormValues(f);
      const port = dgParsePort(v.port);
      const range = dgIsRange(port);
      // a range defaults to OFF: one customer server without proxy-protocol would be unjoinable
      if (!proxyTouched) proxy.checked = !range;
      const r = { host: v.host.trim().toLowerCase(), port, ip: v.ip, mode: v.mode, udp: v.udp, samePort: dgSamePort(v.backend) };
      udpHint.textContent = v.udp
        ? r.host || r.ip
          ? 'UDP matches by port only: clear the domain and pick “Any IP” to use it.'
          : 'Each Geyser / voice-chat port in the range reaches the same port on the server.'
        : 'Bedrock players and voice chat need this. UDP matches by port only (no domain).';
      bedrockRow.hidden = !v.udp;
      bedrockHint.textContent = v.udpProxyProtocol
        ? `Each Geyser must list ${gw.hubIps && gw.hubIps[0] ? gw.hubIps[0] : gw.host} in haproxy-protocol-whitelisted-ips (advanced → bedrock in Geyser's config), or Bedrock players can't join. Voice chat is not affected.`
        : 'Off: Geyser sees the gateway IP for every Bedrock player, so one IP ban hits all of them.';
      fwHint.textContent = port
        ? `Allow ${v.udp ? 'TCP and UDP' : 'TCP'} ${dgPortLabel(port)} in your provider's firewall too (ufw on the VPS is opened for you).`
        : 'Empty = the main player port and any other port DreamGate listens on.';
      proxyHint.textContent = range
        ? 'Every Minecraft server in this range must have proxy-protocol: true (Paper) — any that doesn\'t can\'t be joined. Turn this off to skip it (servers then see the gateway IP).'
        : 'The server must have proxy-protocol: true (Paper) or haproxy-protocol = true (Velocity), or every join fails.';
      const to = r.samePort ? `${v.backend.trim()}, same port` : v.backend || 'server';
      preview.replaceChildren(
        r.host || r.port
          ? el('span', {}, 'Players join with  ', el('b', {}, dgJoinAddress(gw, st, r)), `  (${dgJoinNote(r)})  →  ${to}`)
          : el('span', { class: 'muted' }, 'Fill in a domain, a port or range, or both.')
      );
    };
    f.addEventListener('input', update);
    f.addEventListener('change', update);
    update();
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      const body = { name: v.name, host: v.host, port: dgParsePort(v.port), ip: v.ip, backend: v.backend, proxyProtocol: v.proxyProtocol, mode: v.mode, udp: v.udp, udpProxyProtocol: v.udp && v.udpProxyProtocol };
      if (existing) body.original = { host: existing.host, port: existing.port, ip: existing.ip };
      const r = await wgRun(`${existing ? 'Saving' : 'Adding'} route on ${gw.name}`, 'POST', `/api/dg/gateways/${gw.id}/routes`, body);
      if (r && r.ok) {
        delete dgForms[dgOpen];
        dgOpen = null;
        if (r.result && r.result.route && r.result.route.port) toast(`Route saved — allow TCP ${dgPortLabel(r.result.route.port)} in the provider firewall if it isn't already`);
        else toast('Route saved — live now');
        refreshGateway(gw.id);
      } else if (r && r.fields) markErrors(f, r.fields);
    });
    return f;
  }

  async function dgAction(gw, title, method, path, body) {
    const r = await wgRun(`${title} — ${gw.name}`, method, `/api/dg/gateways/${gw.id}${path}`, body);
    if (r && r.ok) refreshGateway(gw.id);
    return r;
  }

  function dgTotals(s) {
    if (s.portTotals) return s.portTotals;
    const t = { listening: 0, error: 0 };
    for (const x of s.ports || []) t[x.state] = (t[x.state] || 0) + (x.count || 1);
    return t;
  }
  function dgPortsText(s) {
    const t = dgTotals(s);
    const u = s.udpTotals;
    return `${t.listening} TCP port(s) listening${t.error ? `, ${t.error} busy` : ''}${u && (u.listening || u.error) ? `; ${u.listening} UDP${u.error ? `, ${u.error} busy` : ''}` : ''}`;
  }

  // ---- live console ----
  function dgConsole(gw) {
    if (dgConsoles[gw.id]) return dgConsoles[gw.id];
    const log = el('div', { class: 'terminal mono console-log', role: 'log' });
    const bar = el('div', { class: 'console-bar' });
    const c = { running: false, prev: null, since: Math.floor(Date.now() / 1000) - 300, seen: new Set(), timer: null };
    const toggle = el('button', { class: 'btn btn-ghost btn-sm', type: 'button' }, 'Pause');
    const line = (cls, text) => {
      log.append(el('div', { class: `ln ${cls}` }, el('span', { class: 'ts' }, new Date().toLocaleTimeString([], { hour12: false })), text));
      while (log.childElementCount > 1500) log.firstElementChild.remove();
      log.scrollTop = log.scrollHeight;
    };
    const poll = async () => {
      if (!c.running) return;
      try {
        const r = await fetch(`/api/dg/gateways/${gw.id}/state?since=${c.since}`, { credentials: 'same-origin' }).then((x) => x.json());
        if (!r.ok) throw new Error(r.error || 'unknown error');
        const s = r.result;
        dgState[gw.id] = s;
        const p = c.prev;
        if (!p) {
          line('info', `Connected to ${gw.name}: DreamGate ${s.version || '?'} ${s.serviceActive ? 'RUNNING' : 'STOPPED'}, ${s.routes.length} route(s), ${dgPortsText(s)}`);
          const busy = s.ports.filter((x) => x.state === 'error');
          if (busy.length) line('error', `${busy.length} port(s) can't be opened (another program holds them; retried every minute): ${busy.slice(0, 15).map((x) => x.port).join(', ')}${busy.length > 15 ? ' …' : ''}`);
          if (s.config && s.config.logLevel !== 'verbose') line('warn', 'Per-player join lines are off. Turn on “Log every join” to see each player routed.');
          if (!s.serviceActive) line('error', 'The dreamgate service is not running!');
        } else {
          if (p.serviceActive !== s.serviceActive) line(s.serviceActive ? 'info' : 'error', s.serviceActive ? 'DreamGate is back UP' : 'DreamGate went DOWN!');
          if (dgPortsText(s) !== dgPortsText(p)) line('info', `Ports now: ${dgPortsText(s)}`);
          const was = new Set(p.ports.filter((x) => x.state === 'error').map((x) => x.port));
          const fresh = s.ports.filter((x) => x.state === 'error' && !was.has(x.port));
          if (fresh.length) line('error', `Can't open ${fresh.slice(0, 15).map((x) => x.port).join(', ')}${fresh.length > 15 ? ' …' : ''}: ${fresh[0].error}`);
          if (s.stats && p.stats) {
            const dRej = s.stats.rejected - p.stats.rejected;
            if (dRej > 20) line('warn', `${dRej} connections rejected in the last few seconds — bots or an attack?`);
          }
        }
        for (const j of s.journal) {
          if (c.seen.has(j)) continue;
          c.seen.add(j);
          // "2026-12-01T22:00:34+0530 host node[123]: 2026-12-01 16:30:34 [route] …" -> "[route] …"
          const msg = j.replace(/^\S+\s+\S+\s+\S+?:\s*/, '').replace(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+/, '');
          line(/\[(error)\]|fail/i.test(msg) ? 'error' : /\[(reject|warn|drop)\]/.test(msg) ? 'warn' : /\[route\]/.test(msg) ? 'out' : 'arrow', msg);
        }
        if (c.seen.size > 3000) c.seen = new Set([...c.seen].slice(-1000));
        bar.replaceChildren(
          el('span', { class: 'chip' }, el('span', { class: `dot ${s.serviceActive ? 'ok' : 'bad'}`, style: 'margin-right:6px' }), s.serviceActive ? 'running' : 'stopped'),
          el('span', { class: 'chip' }, `players connected ${s.stats ? s.stats.active : '—'}`),
          el('span', { class: 'chip' }, `joins routed ${s.stats ? s.stats.routed : '—'}`),
          el('span', { class: 'chip' }, `rejected ${s.stats ? s.stats.rejected : '—'}`),
          s.stats && s.stats.udpSessions != null && s.udpTotals && s.udpTotals.listening ? el('span', { class: 'chip used' }, `udp sessions ${s.stats.udpSessions}`) : null,
          el('span', { class: 'chip' }, el('span', { class: 'dot ok', style: 'margin-right:6px' }), `${dgTotals(s).listening} port(s) listening`),
          dgTotals(s).error ? el('span', { class: 'chip bad' }, `${dgTotals(s).error} busy`) : null
        );
        c.prev = s;
        c.since = s.time - 1; // journal --since is per-second; duplicates are filtered by `seen`
      } catch (e) {
        line('error', `Could not read the gateway: ${e.message}`);
      }
      if (c.running) c.timer = setTimeout(poll, 5000);
    };
    c.start = () => {
      if (c.running) return;
      c.running = true;
      toggle.textContent = 'Pause';
      poll();
    };
    c.stop = () => {
      c.running = false;
      clearTimeout(c.timer);
      toggle.textContent = 'Resume';
    };
    toggle.addEventListener('click', () => (c.running ? c.stop() : c.start()));
    c.el = el(
      'div',
      { class: 'console' },
      el(
        'div',
        { class: 'terminal-head' },
        el('span', { class: 'dot live' }),
        el('span', { class: 'small' }, `Live console — ${gw.name} (updates every 5 s)`),
        el('span', { style: 'margin-left:auto;display:flex;gap:8px' }, toggle, el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => log.replaceChildren() }, 'Clear'))
      ),
      bar,
      log
    );
    c.open = false;
    dgConsoles[gw.id] = c;
    return c;
  }

  /** Port chips: ranges as one chip, busy ports red (first few, then a count). */
  function dgPortChips(st) {
    const ok = st.ports.filter((p) => p.state === 'listening');
    const busy = st.ports.filter((p) => p.state !== 'listening');
    const chips = ok.slice(0, 12).map((p) =>
      el('span', { class: `chip${p.main ? ' main' : ''}` }, p.to > p.port ? `:${p.port}–${p.to} · ${p.count}` : `:${p.port}${p.main ? ' · main' : ''}`)
    );
    if (ok.length > 12) chips.push(el('span', { class: 'chip' }, `+${ok.length - 12} more`));
    chips.push(...busy.slice(0, 6).map((p) => el('span', { class: 'chip bad', title: p.error || '' }, `:${p.port} · ${p.error || p.state}`)));
    const t = dgTotals(st);
    if (busy.length > 6) chips.push(el('span', { class: 'chip bad', title: busy.map((p) => p.port).join(', ') }, `+${(t.error || busy.length) - 6} more busy`));
    const uOk = (st.udpPorts || []).filter((p) => p.state === 'listening');
    const uBusy = (st.udpPorts || []).filter((p) => p.state !== 'listening');
    chips.push(...uOk.slice(0, 6).map((p) => el('span', { class: 'chip used' }, p.to > p.port ? `udp :${p.port}–${p.to} · ${p.count}` : `udp :${p.port}`)));
    if (uOk.length > 6) chips.push(el('span', { class: 'chip used' }, `udp +${uOk.length - 6} more`));
    chips.push(...uBusy.slice(0, 4).map((p) => el('span', { class: 'chip bad', title: p.error || '' }, `udp :${p.port} · ${p.error || p.state}`)));
    if (uBusy.length > 4) chips.push(el('span', { class: 'chip bad' }, `udp +${uBusy.length - 4} more busy`));
    return chips;
  }

  // ---- render ----
  function renderGateways() {
    const root = $('#gateways');
    if (!root) return;
    const parts = [];
    if (dgOpen === 'add') parts.push(dgKeepForm('add', gatewayForm));
    if (!dgData.gateways.length && dgOpen !== 'add') {
      parts.push(el('div', { class: 'card glass empty' }, el('h3', {}, 'No gateway yet'), el('p', {}, 'Add your DDoS-protected VPS to install DreamGate on it.')));
    }
    for (const gw of dgData.gateways) {
      const st = dgState[gw.id];
      const ready = st && !st.error && st.installed;
      const pill = !st
        ? el('span', { class: 'pill' }, 'checking…')
        : st.error
          ? el('span', { class: 'pill failed', title: st.error }, 'unreachable')
          : !st.installed
            ? el('span', { class: 'pill failed' }, 'not installed')
            : el('span', { class: `pill ${st.serviceActive ? 'success' : 'failed'}` }, st.serviceActive ? 'running' : 'stopped');
      const mainPort = ready && st.config ? st.config.listenPort : null;
      const verbose = ready && st.config && st.config.logLevel === 'verbose';

      const rows = ready
        ? st.routes.map((r) => {
            const join = dgJoinAddress(gw, st, r);
            return el(
              'tr',
              {},
              el('td', {}, el('div', { style: 'font-weight:600' }, r.name), el('div', { class: 'muted small' }, `${r.mode === 'any' ? 'Minecraft + TCP' : 'Minecraft'}${r.udp ? ' + UDP' : ''}`)),
              el(
                'td',
                {},
                el('div', { class: 'mono', style: 'display:flex;gap:6px;align-items:center' }, join, el('button', { type: 'button', class: 'icon-btn inline', title: 'Copy', 'aria-label': `Copy ${join}`, html: ICONS.copy, onclick: () => copy(join) })),
                el('div', { class: 'muted small' }, dgJoinNote(r))
              ),
              el('td', { class: 'mono' }, r.backend, r.samePort ? el('div', { class: 'muted small', style: 'font-family:inherit' }, 'same port as joined') : null),
              el(
                'td',
                {},
                el('span', { class: `chip${r.proxyProtocol ? ' main' : ''}` }, r.proxyProtocol ? 'Java: on' : 'Java: off'),
                r.udp ? el('div', { style: 'margin-top:6px' }, el('span', { class: `chip${r.udpProxyProtocol ? ' main' : ''}` }, r.udpProxyProtocol ? 'Bedrock: on' : 'Bedrock: off')) : null
              ),
              el(
                'td',
                { class: 'actions' },
                el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { dgOpen = `edit:${gw.id}:${dgKey(r)}`; renderGateways(); } }, 'Edit'),
                el(
                  'button',
                  {
                    class: 'btn btn-danger btn-sm',
                    type: 'button',
                    onclick: async () => {
                      if (!confirm(`Delete route “${r.name}”?\n\nPlayers joining with ${join} stop reaching ${r.backend} right away.`)) return;
                      const q = new URLSearchParams();
                      for (const k of ['host', 'port', 'ip']) if (r[k]) q.set(k, r[k]);
                      await dgAction(gw, `Deleting route ${r.name}`, 'DELETE', `/routes?${q}`);
                    },
                  },
                  'Delete'
                )
              )
            );
          })
        : [];

      const editing = ready ? st.routes.find((r) => dgOpen === `edit:${gw.id}:${dgKey(r)}`) : null;
      const con = dgConsoles[gw.id];

      const card = el(
        'div',
        { class: 'card glass hub' },
        el(
          'div',
          { class: 'hub-head' },
          el(
            'div',
            {},
            el('h2', {}, gw.name, pill),
            el(
              'div',
              { class: 'hub-meta' },
              el('span', {}, 'Server ', el('b', {}, gw.host), gw.hubName ? ` (tunnel hub ${gw.hubName})` : ''),
              mainPort ? el('span', {}, 'Main port ', el('b', {}, String(mainPort))) : null,
              ready && st.stats ? el('span', {}, 'Players connected ', el('b', {}, String(st.stats.active))) : null,
              ready && st.stats ? el('span', {}, 'Joins routed ', el('b', {}, String(st.stats.routed))) : null,
              ready ? el('span', {}, 'Version ', el('b', {}, st.version || '?')) : null
            ),
            ready && st.ports.length
              ? el(
                  'div',
                  { class: 'chips' },
                  dgPortChips(st)
                )
              : null
          ),
          el(
            'div',
            { class: 'hub-actions' },
            ready ? el('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => { dgOpen = `route:${gw.id}`; renderGateways(); } }, '+ Add route') : null,
            el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { dgState[gw.id] = null; renderGateways(); refreshGateway(gw.id); } }, 'Refresh'),
            ready
              ? el(
                  'button',
                  {
                    class: 'btn btn-ghost btn-sm',
                    type: 'button',
                    onclick: () => {
                      const c = dgConsole(gw);
                      c.open = !c.open;
                      if (c.open) c.start();
                      else c.stop();
                      renderGateways();
                    },
                  },
                  con && con.open ? 'Hide console' : 'Live console'
                )
              : null,
            ready
              ? el(
                  'button',
                  {
                    class: 'btn btn-ghost btn-sm',
                    type: 'button',
                    title: 'Restarts DreamGate: players online right now are disconnected',
                    onclick: () => dgAction(gw, verbose ? 'Turning off join logging' : 'Turning on join logging', 'PUT', '/settings', { logLevel: verbose ? 'info' : 'verbose' }),
                  },
                  verbose ? 'Stop logging joins' : 'Log every join'
                )
              : null,
            ready
              ? el(
                  'button',
                  {
                    class: 'btn btn-ghost btn-sm',
                    type: 'button',
                    onclick: () => confirm(`Restart DreamGate on ${gw.host}?\n\nEveryone connected through it is disconnected and can rejoin right away.`) && dgAction(gw, 'Restarting', 'POST', '/restart'),
                  },
                  'Restart'
                )
              : null,
            el(
              'button',
              {
                class: 'btn btn-danger btn-sm',
                type: 'button',
                onclick: async () => {
                  if (!confirm(`Remove “${gw.name}” from the control panel?\n\nDreamGate keeps running on ${gw.host} with all its routes — this only stops managing it from here.`)) return;
                  const r = await wgRun(`Removing gateway ${gw.name}`, 'DELETE', `/api/dg/gateways/${gw.id}`);
                  if (r && r.ok) loadGateways();
                },
              },
              'Remove'
            )
          )
        ),
        st && st.error ? el('p', { class: 'field-error', style: 'margin:12px 0 0' }, `Could not read the gateway: ${st.error}`) : null,
        st && !st.error && !st.installed
          ? el('div', { class: 'note', style: 'margin:14px 0 0' }, 'DreamGate is not installed on this server any more. Remove the gateway here and add it again to reinstall it.')
          : null,
        ready && st.apiError ? el('p', { class: 'field-error', style: 'margin:12px 0 0' }, st.apiError) : null,
        ready && st.updateAvailable
          ? el(
              'div',
              { class: 'note', style: 'margin:14px 0 0;display:flex;gap:12px;align-items:center;flex-wrap:wrap' },
              el('span', {}, `DreamGate ${st.latest} is available (this server runs ${st.version || 'an older version'}). Updating keeps all routes and settings; it restarts DreamGate, so players online are disconnected and can rejoin right away.`),
              el('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => dgAction(gw, `Updating to DreamGate ${st.latest}`, 'POST', '/update') }, `Update to ${st.latest}`)
            )
          : null,
        ready && st.routes.length
          ? el(
              'table',
              { class: 'nodes' },
              el('thead', {}, el('tr', {}, ['Route', 'Players join with', 'Goes to server', 'Real player IP', ''].map((h) => el('th', {}, h)))),
              el('tbody', {}, rows)
            )
          : ready
            ? el('p', { class: 'muted small', style: 'margin:16px 0 0' }, 'No routes yet. Add your first server with “+ Add route”.')
            : null,
        ready && st.routes.some((r) => r.port)
          ? el(
              'div',
              { class: 'note', style: 'margin:14px 0 0' },
              `Every route port or range must also be allowed in the provider's firewall in front of ${gw.host} (TCP${st.routes.some((r) => r.udp) ? ', and UDP for routes with UDP on' : ''}). If a port shows as listening here but players time out, that firewall is blocking it.`
            )
          : null,
        dgOpen === `route:${gw.id}` ? dgKeepForm(`route:${gw.id}`, () => routeForm(gw)) : null,
        editing ? dgKeepForm(dgOpen, () => routeForm(gw, editing)) : null,
        con && con.open ? con.el : null
      );
      parts.push(card);
    }
    root.replaceChildren(...parts);
  }


  // ---------------------------------------------------------------------------
  // Finance (owner + partner)
  // ---------------------------------------------------------------------------
  const FIN = { data: null, period: 'all', form: null, editing: null, filter: { type: '', person: '', q: '', deleted: false }, showSettings: false };
  const money = (p) => {
    const neg = p < 0;
    const v = Math.abs(p) / 100;
    return `${neg ? '−' : ''}₹${v.toLocaleString('en-IN', { minimumFractionDigits: v % 1 ? 2 : 0, maximumFractionDigits: 2 })}`;
  };
  const today = () => {
    const d = new Date();
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10);
  };
  const monthName = (ym) => new Date(`${ym}-01T00:00:00`).toLocaleDateString('en-IN', { month: 'long', year: 'numeric' });
  const TYPE_LABEL = { expense: 'Expense', income: 'Payment received', transfer: 'Transfer' };

  function finPeriodRange(key) {
    if (key === 'all') return {};
    if (/^\d{4}-\d{2}$/.test(key)) {
      const [y, m] = key.split('-').map(Number);
      const last = new Date(y, m, 0).getDate();
      return { from: `${key}-01`, to: `${key}-${String(last).padStart(2, '0')}` };
    }
    if (/^\d{4}$/.test(key)) return { from: `${key}-01-01`, to: `${key}-12-31` };
    return {};
  }
  function finPeriodLabel(key) {
    if (key === 'all') return 'all time';
    if (/^\d{4}-\d{2}$/.test(key)) return monthName(key);
    return key;
  }

  async function showFinance() {
    $('#view-finance').hidden = false;
    await loadFinance();
  }

  async function loadFinance() {
    const r = finPeriodRange(FIN.period);
    const q = new URLSearchParams();
    if (r.from) q.set('from', r.from);
    if (r.to) q.set('to', r.to);
    try {
      const res = await api('GET', `/api/finance?${q}`);
      FIN.data = res.result;
    } catch {
      return;
    }
    renderFinPeriods();
    renderFinance();
  }

  function renderFinPeriods() {
    const sel = $('#fin-period');
    const months = new Set(FIN.data.entries.filter((e) => !e.deleted).map((e) => e.date.slice(0, 7)));
    months.add(today().slice(0, 7));
    const years = new Set([...months].map((m) => m.slice(0, 4)));
    const opts = [['all', 'All time'], ...[...years].sort().reverse().map((y) => [y, `Year ${y}`]), ...[...months].sort().reverse().map((m) => [m, monthName(m)])];
    sel.replaceChildren(...opts.map(([v, t]) => el('option', { value: v }, t)));
    sel.value = FIN.period;
  }
  $('#fin-period').addEventListener('change', (e) => {
    FIN.period = e.target.value;
    loadFinance();
  });
  $('#fin-add-btn').addEventListener('click', () => {
    FIN.editing = null;
    FIN.form = { type: 'expense', person: ME.who };
    renderFinance();
    setTimeout(() => $('#fin-form input[name="amount"]') && $('#fin-form input[name="amount"]').focus(), 30);
  });

  function finForm() {
    const d = FIN.data;
    const names = d.settings.names;
    const init = FIN.form;
    const editing = FIN.editing ? d.entries.find((e) => e.id === FIN.editing) : null;
    const v = editing ? { ...editing, amount: editing.amount / 100 } : { date: today(), ...init };
    let type = v.type || 'expense';
    const typeBtns = el('div', { class: 'fin-seg', role: 'tablist' });
    const personSel = el('select', { name: 'person' });
    const catSel = el('select', { name: 'category' });
    const personLabel = el('span', {});
    const noteHint = el('small', { class: 'hint' });
    const f = el(
      'form',
      { class: 'card glass fin-form', id: 'fin-form', novalidate: true },
      el('div', { class: 'card-title' }, editing ? 'Edit entry' : 'Add an entry'),
      typeBtns,
      el(
        'div',
        { class: 'row row-3' },
        wgField('Amount (₹)', wgInput('amount', { inputmode: 'decimal', class: 'mono', placeholder: '1500', value: v.amount != null ? String(v.amount) : '' })),
        wgField('Date', wgInput('date', { type: 'date', value: v.date })),
        el('label', { class: 'field' }, personLabel, personSel)
      ),
      el('div', { class: 'row row-2' }, wgField('Category', catSel), wgField('Note', wgInput('note', { value: v.note || '', maxlength: 300 }), noteHint)),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, editing ? 'Save changes' : 'Add entry'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { FIN.form = null; FIN.editing = null; renderFinance(); } }, 'Cancel')
      )
    );
    const sync = () => {
      typeBtns.replaceChildren(
        ...['expense', 'income', 'transfer'].map((t) =>
          el('button', { type: 'button', class: `fin-seg-btn${t === type ? ' on' : ''}`, role: 'tab', 'aria-selected': String(t === type), onclick: () => { type = t; sync(); } }, TYPE_LABEL[t])
        )
      );
      const keepP = personSel.value || v.person || ME.who;
      if (type === 'transfer') {
        personLabel.textContent = 'Direction';
        personSel.replaceChildren(el('option', { value: 'a' }, `${names.a} paid ${names.b}`), el('option', { value: 'b' }, `${names.b} paid ${names.a}`));
      } else {
        personLabel.textContent = type === 'expense' ? 'Paid by' : 'Received by';
        personSel.replaceChildren(el('option', { value: 'a' }, names.a), el('option', { value: 'b' }, names.b));
      }
      personSel.value = keepP;
      const keepC = catSel.value || v.category;
      catSel.replaceChildren(...d.categories[type].map((c) => el('option', { value: c }, c)));
      if (d.categories[type].includes(keepC)) catSel.value = keepC;
      noteHint.textContent =
        type === 'income' ? 'Who paid: customer name, Discord tag or invoice number.' : type === 'expense' ? 'What it was for, e.g. “InServers mt1 – December”.' : 'e.g. “UPI settlement”.';
    };
    sync();
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const val = { ...wgFormValues(f), type };
      const btn = $('button[type=submit]', f);
      btn.disabled = true;
      try {
        if (editing) await api('PUT', `/api/finance/entries/${editing.id}`, val);
        else await api('POST', '/api/finance/entries', val);
        toast(editing ? 'Entry updated' : 'Entry added');
        FIN.form = null;
        FIN.editing = null;
        await loadFinance();
      } catch (err) {
        if (err.data && err.data.fields) markErrors(f, err.data.fields);
        else toast(err.message);
      } finally {
        btn.disabled = false;
      }
    });
    return f;
  }

  function finSettings() {
    const s = FIN.data.settings;
    const pw = wgPwInput('partnerPassword');
    const f = el(
      'form',
      { class: 'card glass fin-form', novalidate: true },
      el('div', { class: 'card-title' }, 'Finance settings'),
      el(
        'div',
        { class: 'row row-3' },
        wgField('First name (main login)', wgInput('nameA', { value: s.names.a })),
        wgField('Second name', wgInput('nameB', { value: s.names.b })),
        wgField(`${s.names.a}’s share of profit (%)`, wgInput('splitA', { type: 'number', min: 0, max: 100, step: '0.5', value: s.splitA }), `${s.names.b} gets the rest (${s.splitB}% now).`)
      ),
      el(
        'div',
        { class: 'row row-2' },
        wgField(
          s.partnerLogin ? `New password for ${s.names.b}` : `${s.names.b}’s password`,
          pw,
          s.partnerLogin
            ? `${s.names.b}’s login is ON. Enter a new one to change it (signs them out), or remove it below.`
            : `${s.names.b} signs in on this same page with this password and sees ONLY Finance.`
        ),
        el('div')
      ),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Save settings'),
        s.partnerLogin
          ? el('button', { class: 'btn btn-danger', type: 'button', onclick: async () => {
              if (!confirm(`Remove ${s.names.b}’s login? They’re signed out right away.`)) return;
              await api('PUT', '/api/finance/settings', { removePartnerLogin: true });
              toast(`${s.names.b}’s login removed`);
              await loadFinance();
            } }, `Remove ${s.names.b}’s login`)
          : null,
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { FIN.showSettings = false; renderFinance(); } }, 'Close')
      )
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      if (!v.partnerPassword) delete v.partnerPassword;
      try {
        await api('PUT', '/api/finance/settings', v);
        toast(v.partnerPassword ? `Saved — ${FIN.data.settings.names.b}’s password set` : 'Settings saved');
        FIN.showSettings = false;
        await loadFinance();
      } catch (err) {
        if (err.data && err.data.fields) markErrors(f, err.data.fields);
        else toast(err.message);
      }
    });
    return f;
  }

  function finPersonCard(key) {
    const s = FIN.data.summary;
    const p = s.people[key];
    const per = finPeriodLabel(FIN.period);
    const status =
      p.balance > 0
        ? el('div', { class: 'fin-bal owed' }, `Is owed ${money(p.balance)}`)
        : p.balance < 0
          ? el('div', { class: 'fin-bal owes' }, `Owes ${money(-p.balance)}`)
          : el('div', { class: 'fin-bal even' }, 'All square');
    const row = (k, v, cls = '') => el('div', { class: `fin-row ${cls}` }, el('span', {}, k), el('b', {}, v));
    return el(
      'div',
      { class: `card glass fin-person${key === ME.who ? ' me' : ''}` },
      el('div', { class: 'fin-person-head' }, el('h3', {}, p.name, key === ME.who ? el('span', { class: 'chip main', style: 'margin-left:8px' }, 'you') : null), el('span', { class: 'chip' }, `${p.split}% share`)),
      el('div', { class: 'fin-sub' }, per),
      row('Payments received', money(p.received), 'pos'),
      row('Expenses paid', money(p.spent), 'neg'),
      row('Their share of profit', money(p.share), p.share < 0 ? 'neg' : 'pos'),
      el('div', { class: 'fin-sub', style: 'margin-top:12px' }, 'For settling up (all time)'),
      row('Business money they hold', money(p.cash)),
      row('Fair share of all profit', money(p.allShare)),
      status
    );
  }

  function renderFinance() {
    const root = $('#fin');
    if (!root || !FIN.data) return;
    const d = FIN.data;
    const s = d.summary;
    const names = d.settings.names;
    const per = finPeriodLabel(FIN.period);
    const parts = [];

    if (FIN.form || FIN.editing) parts.push(finForm());
    if (FIN.showSettings && ME.role === 'owner') parts.push(finSettings());

    // totals
    const stat = (label, val, cls, sub) => el('div', { class: `card glass fin-stat ${cls || ''}` }, el('span', {}, label), el('b', {}, val), sub ? el('small', {}, sub) : null);
    parts.push(
      el(
        'div',
        { class: 'fin-stats' },
        stat('Money in', money(s.income), 'pos', `Payments received · ${per}`),
        stat('Money out', money(s.expense), 'neg', `Expenses · ${per}`),
        stat(s.profit >= 0 ? 'Profit' : 'Loss', money(s.profit), s.profit >= 0 ? 'pos big' : 'neg big', `Hosting ${s.profit >= 0 ? 'profit' : 'loss'} · ${per}`)
      )
    );

    // settle-up
    if (s.settle) {
      parts.push(
        el(
          'div',
          { class: 'card glass fin-settle' },
          el('div', {}, el('b', {}, `${names[s.settle.from]} should pay ${names[s.settle.to]} ${money(s.settle.amount)}`), el('div', { class: 'muted small' }, 'to split all profit so far by your shares. Record it once the money is sent.')),
          el('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => {
            FIN.editing = null;
            FIN.form = { type: 'transfer', person: s.settle.from, amount: s.settle.amount / 100, note: 'Settlement' };
            renderFinance();
            window.scrollTo({ top: 0, behavior: 'smooth' });
          } }, 'Record settlement')
        )
      );
    } else if (d.entries.some((e) => !e.deleted)) {
      parts.push(el('div', { class: 'card glass fin-settle even' }, el('b', {}, 'You’re all square'), el('span', { class: 'muted small' }, 'Nobody owes anybody: profit is split exactly by your shares.')));
    }

    parts.push(el('div', { class: 'fin-people' }, finPersonCard('a'), finPersonCard('b')));

    // ledger
    const F = FIN.filter;
    const term = F.q.trim().toLowerCase();
    const rows = d.entries.filter(
      (e) =>
        (F.deleted || !e.deleted) &&
        (!F.type || e.type === F.type) &&
        (!F.person || e.person === F.person) &&
        (!term || `${e.note} ${e.category} ${money(e.amount)}`.toLowerCase().includes(term)) &&
        (FIN.period === 'all' || (() => { const r = finPeriodRange(FIN.period); return e.date >= r.from && e.date <= r.to; })())
    );
    const filters = el(
      'div',
      { class: 'fin-filters' },
      el('select', { onchange: (e) => { F.type = e.target.value; renderFinance(); } }, el('option', { value: '' }, 'All types'), ...['expense', 'income', 'transfer'].map((t) => el('option', { value: t, selected: F.type === t }, TYPE_LABEL[t]))),
      el('select', { onchange: (e) => { F.person = e.target.value; renderFinance(); } }, el('option', { value: '' }, `${names.a} + ${names.b}`), el('option', { value: 'a', selected: F.person === 'a' }, names.a), el('option', { value: 'b', selected: F.person === 'b' }, names.b)),
      el('input', { type: 'search', placeholder: 'Search notes…', value: F.q, oninput: (e) => { F.q = e.target.value; renderFinance(); const i = $('.fin-filters input[type=search]'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }),
      el('label', { class: 'fin-check' }, el('input', { type: 'checkbox', checked: F.deleted, onchange: (e) => { F.deleted = e.target.checked; renderFinance(); } }), 'Show deleted')
    );
    const who = (k) => names[k] || k;
    const tr = rows.map((e) => {
      const sign = e.type === 'income' ? '+' : e.type === 'expense' ? '−' : '';
      const meta = [`added by ${who(e.createdBy)} · ${new Date(e.createdAt).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })}`];
      if (e.updatedBy) meta.push(`edited by ${who(e.updatedBy)}`);
      if (e.deleted) meta.push(`deleted by ${who(e.deletedBy)}`);
      return el(
        'tr',
        { class: e.deleted ? 'deleted' : '' },
        el('td', { class: 'mono' }, new Date(`${e.date}T00:00:00`).toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' })),
        el('td', {}, el('span', { class: `fin-type ${e.type}` }, TYPE_LABEL[e.type])),
        el('td', {}, e.type === 'transfer' ? `${who(e.person)} → ${who(e.person === 'a' ? 'b' : 'a')}` : who(e.person)),
        el('td', {}, el('div', {}, e.note || '—'), el('div', { class: 'muted small' }, `${e.category} · ${meta.join(' · ')}`)),
        el('td', { class: `mono fin-amt ${e.type}` }, `${sign}${money(e.amount)}`),
        el(
          'td',
          { class: 'actions' },
          e.deleted
            ? el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: async () => { await api('POST', `/api/finance/entries/${e.id}/restore`); toast('Entry restored'); loadFinance(); } }, 'Restore')
            : [
                el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { FIN.form = null; FIN.editing = e.id; renderFinance(); window.scrollTo({ top: 0, behavior: 'smooth' }); } }, 'Edit'),
                el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: async () => {
                  if (!confirm(`Delete this ${TYPE_LABEL[e.type].toLowerCase()} of ${money(e.amount)}?\n\nIt stops counting in the totals, but stays in the log (you can restore it with “Show deleted”).`)) return;
                  await api('DELETE', `/api/finance/entries/${e.id}`);
                  toast('Entry deleted');
                  loadFinance();
                } }, 'Delete'),
              ]
        )
      );
    });
    parts.push(
      el(
        'div',
        { class: 'card glass fin-block' },
        el('div', { class: 'fin-block-head' }, el('h2', {}, 'All entries'), el('span', { class: 'muted small' }, `${rows.length} shown`)),
        filters,
        rows.length
          ? el('div', { class: 'g-tw' }, el('table', { class: 'nodes fin-table' }, el('thead', {}, el('tr', {}, ['Date', 'Type', 'Who', 'Details', 'Amount', ''].map((h) => el('th', {}, h)))), el('tbody', {}, tr)))
          : el('p', { class: 'muted small' }, d.entries.length ? 'No entries match.' : 'Nothing recorded yet. Click “Add entry” to record your first expense or payment.')
      )
    );

    // month by month
    if (s.monthly.length) {
      parts.push(
        el(
          'div',
          { class: 'card glass fin-block' },
          el('div', { class: 'fin-block-head' }, el('h2', {}, 'Month by month')),
          el(
            'div',
            { class: 'g-tw' },
            el(
              'table',
              { class: 'nodes fin-table' },
              el('thead', {}, el('tr', {}, ['Month', 'Money in', 'Money out', 'Profit / loss', `${names.a}’s share`, `${names.b}’s share`].map((h) => el('th', {}, h)))),
              el(
                'tbody',
                {},
                s.monthly.map((m) =>
                  el(
                    'tr',
                    {},
                    el('td', {}, monthName(m.month)),
                    el('td', { class: 'mono fin-amt income' }, money(m.income)),
                    el('td', { class: 'mono fin-amt expense' }, money(m.expense)),
                    el('td', { class: `mono fin-amt ${m.profit >= 0 ? 'income' : 'expense'}` }, money(m.profit)),
                    el('td', { class: 'mono' }, money(m.shareA)),
                    el('td', { class: 'mono' }, money(m.shareB))
                  )
                )
              )
            )
          )
        )
      );
    }

    // where the money goes
    if (s.byCategory.length) {
      const max = s.byCategory[0][1] || 1;
      parts.push(
        el(
          'div',
          { class: 'card glass fin-block' },
          el('div', { class: 'fin-block-head' }, el('h2', {}, 'Where the money goes'), el('span', { class: 'muted small' }, per)),
          el('div', { class: 'fin-bars' }, s.byCategory.map(([c, v]) => el('div', { class: 'fin-bar' }, el('span', {}, c), el('div', { class: 'fin-track' }, el('i', { style: `width:${Math.max(2, (v / max) * 100)}%` })), el('b', { class: 'mono' }, money(v)))))
        )
      );
    }

    // activity log
    parts.push(
      el(
        'div',
        { class: 'card glass fin-block' },
        el('div', { class: 'fin-block-head' }, el('h2', {}, 'Activity log'), el('span', { class: 'muted small' }, 'every add, edit and delete, newest first')),
        d.log.length
          ? el(
              'ul',
              { class: 'fin-log' },
              d.log.map((l) =>
                el(
                  'li',
                  {},
                  el('span', { class: `fin-dot ${l.action}` }),
                  el('div', {}, el('div', {}, l.text), l.before ? el('div', { class: 'muted small' }, `Changed: ${l.changed.map((k) => `${k} was ${k === 'amount' ? money(l.before[k]) : k === 'person' ? who(l.before[k]) : l.before[k]}`).join(', ')}`) : null),
                  el('time', { class: 'muted small mono' }, new Date(l.at).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' }))
                )
              )
            )
          : el('p', { class: 'muted small' }, 'No activity yet.')
      )
    );

    if (ME.role === 'owner' && !FIN.showSettings) {
      parts.push(
        el(
          'div',
          { class: 'fin-foot' },
          el('span', { class: 'muted small' }, `${names.a} ${d.settings.splitA}% · ${names.b} ${d.settings.splitB}% · ${names.b}’s login ${d.settings.partnerLogin ? 'on' : 'off'}`),
          el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { FIN.showSettings = true; renderFinance(); window.scrollTo({ top: 0, behavior: 'smooth' }); } }, 'Finance settings')
        )
      );
    }
    root.replaceChildren(...parts);
  }

  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // Credentials: every login and key in one place
  // ---------------------------------------------------------------------------
  const CR = { forms: {} };
  async function showCredentials() {
    $('#view-credentials').hidden = false;
    if (!CRED) $('#creds').replaceChildren(el('div', { class: 'card glass' }, el('p', { class: 'muted' }, 'Loading…')));
    await loadCreds(true);
    renderCredentials();
  }
  async function crRun(title, method, url, body) {
    const r = await wgRun(title, method, url, body);
    if (r && r.ok) {
      CR.forms = {};
      SH.data = null; // Protection reloads with the new logins
      await loadCreds(true);
      renderCredentials();
    }
    return r;
  }

  const ROLE_INFO = {
    shield: { title: 'Magic Transit / DDoS protection VPS', text: 'The protected VPSes players connect to. DreamGate runs on these.', add: 'Add a protection VPS', ph: 'mt1', used: 'Set up DreamGate on it from the DreamGate page.' },
    node: { title: 'Nodes', text: 'Your Pterodactyl nodes, where the game servers run. Add as many as you like and link each one to its node in Pterodactyl.', add: 'Add a node', ph: 'google-1', used: 'Linked nodes can have their firewall locked to the shield.' },
    panel: { title: 'Panel', text: 'The machine running the Pterodactyl panel. It can be the same machine as one of your nodes.', add: 'Add the panel machine', ph: 'panel', used: 'Used to switch the address customers see (IP aliases).' },
  };
  const SOURCE = { credentials: 'saved here', 'tunnel hub': 'login from a tunnel hub', 'tunnel node': 'login from a tunnel node', gateway: 'login from DreamGate', protection: 'login from Protection' };

  function crAddForm(role) {
    const info = ROLE_INFO[role];
    const extra = [];
    if (role === 'node' && (CRED.nodes || []).length) {
      extra.push(wgField('Pterodactyl node', el('select', { name: 'pteroNodeId' }, el('option', { value: '' }, 'Link later'), CRED.nodes.map((n) => el('option', { value: String(n.id) }, n.name))), 'Which node in Pterodactyl this machine is.'));
    }
    if (role === 'panel') extra.push(wgField('Panel folder', wgInput('dir', { value: '/var/www/pterodactyl', class: 'mono' })));
    const form = el(
      'form',
      { novalidate: true },
      el('div', { class: 'row row-4' }, wgField('Name', wgInput('name', { placeholder: info.ph })), wgField('IP address', wgInput('host', { class: 'mono', placeholder: role === 'shield' ? '2.27.157.201' : '34.131.69.55' })), wgField('SSH port', wgInput('sshPort', { type: 'number', value: 22, class: 'mono' })), wgField('Root password', wgPwInput('password'))),
      extra.length ? el('div', { class: 'row row-2' }, extra) : null,
      el('p', { class: 'muted small' }, 'The root password is used once to install the control panel’s SSH key and is never stored. Already saved in another section, or used by a tunnel or gateway? Just enter its IP: no password needed.'),
      el('div', { class: 'form-actions' }, el('button', { class: 'btn btn-primary', type: 'submit' }, info.add))
    );
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(form);
      const r = await crRun(`${info.add}: ${v.host || ''}`, 'POST', '/api/credentials/servers', { ...v, role });
      if (r && !r.ok && r.fields) markErrors(form, r.fields);
    });
    return el('details', { class: 'cr-add' }, el('summary', {}, `+ ${info.add}`), form);
  }

  const MOVES = [
    ['shield', 'Magic Transit VPS'],
    ['node', 'Node'],
    ['panel', 'Panel'],
    ['node,panel', 'Node + Panel'],
  ];
  function crMove(x) {
    const cur = [...(x.roles || [])].sort().join(',');
    return el(
      'select',
      {
        class: 'cr-move',
        title: 'Move to another section',
        'aria-label': `Section for ${x.name}`,
        onchange: (e) => {
          const v = e.target.value;
          if (!v || v === cur) return;
          crRun(`Moving ${x.name}`, 'PUT', '/api/credentials/servers/roles', { ref: x.ref, roles: v.split(',') });
        },
      },
      el('option', { value: '' }, cur ? 'Move to…' : 'Put under…'),
      MOVES.filter(([v]) => v !== cur).map(([v, l]) => el('option', { value: v }, l))
    );
  }

  function crRow(x, role) {
    const found = (d) => (d ? [d.panel && 'Pterodactyl panel', d.wings && 'Wings', d.dreamgate && 'DreamGate', d.wireguard && 'WireGuard'].filter(Boolean).map((t) => el('span', { class: 'chip' }, t)) : []);
    const extra = [];
    if (role === 'node') {
      const refs = x.refs || [x.ref];
      const linked = (CRED.nodes || []).find((n) => n.login && (refs.includes(n.login.ref) || n.login.host === x.host));
      const sel = el(
        'select',
        {
          onchange: (e) => {
            const id = e.target.value;
            if (id) crRun(`Linking ${x.name} to its Pterodactyl node`, 'PUT', `/api/credentials/nodes/${id}`, { ref: x.ref });
            else if (linked) crRun(`Unlinking ${x.name}`, 'PUT', `/api/credentials/nodes/${linked.id}`, { ref: null });
          },
        },
        el('option', { value: '' }, (CRED.nodes || []).length ? 'Not linked' : 'Connect Pterodactyl first'),
        (CRED.nodes || []).map((n) => el('option', { value: String(n.id), selected: Boolean(linked && linked.id === n.id) }, n.name))
      );
      extra.push(el('td', {}, sel));
    }
    return el(
      'tr',
      {},
      el('td', {}, el('div', { style: 'font-weight:600' }, x.name), el('div', { class: 'muted small mono' }, `root@${x.host}:${x.port}`), el('div', { class: 'muted small' }, SOURCE[x.source] || x.source)),
      el('td', {}, el('div', { class: 'chips', style: 'margin-top:0' }, found(x.detected)), x.detected && x.detected.os ? el('div', { class: 'muted small', style: 'margin-top:4px' }, x.detected.os) : null),
      ...extra,
      el('td', { class: 'small' }, x.usedBy.length ? x.usedBy.map((u) => el('div', {}, u)) : el('span', { class: 'muted' }, 'nothing yet')),
      el(
        'td',
        { class: 'actions' },
        crMove(x),
        el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => crRun(`Testing ${x.name}`, 'POST', '/api/credentials/servers/test', { ref: x.ref }) }, 'Test'),
        x.source === 'credentials' && role
          ? el(
              'button',
              {
                class: 'btn btn-danger btn-sm',
                type: 'button',
                onclick: () =>
                  confirm(x.roles.length > 1 ? `Take ${x.name} out of ${ROLE_INFO[role].title}?\n\nIt stays saved in its other section.` : `Remove ${x.name} (${x.host})?\n\nThe control panel’s key is taken off the server.`) &&
                  crRun(`Removing ${x.name} from ${ROLE_INFO[role].title}`, 'PUT', '/api/credentials/servers/role', { ref: x.ref, role, on: false }),
              },
              x.roles.length > 1 ? 'Take out' : 'Remove'
            )
          : null
      )
    );
  }

  function crSection(role) {
    const info = ROLE_INFO[role];
    const list = CRED.servers.filter((x) => (x.roles || []).includes(role));
    const head = ['Server', 'Runs', ...(role === 'node' ? ['Pterodactyl node'] : []), 'Used by', ''];
    const parts = [el('div', { class: 'card-title' }, `${info.title} · ${list.length}`), el('p', { class: 'muted small' }, info.text, ' ', info.used)];
    if (role === 'panel') {
      const st = CRED.pterodactyl || {};
      const pref = st.panelSsh && st.panelSsh.ref;
      const cur = pref ? CRED.servers.find((x) => x.ref === pref || (x.refs || []).includes(pref)) : null;
      const suggest = !cur && !(st.panelSsh && st.panelSsh.host) ? list[0] || CRED.servers.find((x) => x.detected && x.detected.panel) || null : null;
      const sel = credSelect('panelRef', cur ? cur.ref : suggest ? suggest.ref : '', {}, 'panel');
      const dir = wgInput('dir', { value: (st.panelSsh && st.panelSsh.dir) || '/var/www/pterodactyl', class: 'mono' });
      parts.push(
        el(
          'div',
          { class: 'row row-3', style: 'align-items:end' },
          wgField('Pterodactyl panel runs on', sel, cur ? `In use: ${cur.name} (${cur.host})` : st.panelSsh && st.panelSsh.host ? `In use: ${st.panelSsh.host}` : suggest ? `Suggested: ${suggest.name} has the panel installed. Click Save to use it.` : 'Not set yet: pick any saved server, a node included.'),
          wgField('Panel folder', dir),
          el('div', { class: 'form-actions', style: 'margin:0 0 18px' }, el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => crRun('Setting the panel server', 'PUT', '/api/credentials/panel', { ref: sel.value || null, dir: dir.value }) }, 'Save'))
        )
      );
    }
    if (list.length) parts.push(el('table', { class: 'nodes' }, el('thead', {}, el('tr', {}, head.map((h) => el('th', {}, h)))), el('tbody', {}, list.map((x) => crRow(x, role)))));
    else if (role !== 'panel') parts.push(el('p', { class: 'muted' }, 'None yet.'));
    if (role === 'node') {
      const unlinked = (CRED.nodes || []).filter((n) => !n.login);
      if (unlinked.length) parts.push(el('p', { class: 'small', style: 'color:#fcd34d;margin-top:10px' }, `Pterodactyl node(s) without a login yet: ${unlinked.map((n) => n.name).join(', ')}. ${list.length ? 'Pick them in the “Pterodactyl node” column, or add' : 'Add'} the machine below.`));
    }
    if (!CR.forms[`add:${role}`]) CR.forms[`add:${role}`] = crAddForm(role);
    parts.push(CR.forms[`add:${role}`]);
    return el('div', { class: 'card glass' }, parts);
  }

  function crPtero() {
    const st = CRED.pterodactyl || {};
    const f = el(
      'form',
      { class: 'card glass', novalidate: true },
      el('div', { class: 'card-title' }, 'Pterodactyl'),
      el('p', { class: 'muted small' }, 'Used by Protection to read nodes, servers and allocations (Application key) and to read and fix server config files (Client key of a root admin). Keys are stored encrypted; only the last 4 characters are shown.'),
      el(
        'div',
        { class: 'row row-3' },
        wgField('Panel address', wgInput('pteroUrl', { value: st.pteroUrl || 'https://panel.dreamnodes.cloud' })),
        wgField('Application API key', wgPwInput('appKey'), st.appKey ? `Saved (${st.appKey}). Empty = keep it.` : 'Admin → Application API → Create (Read & Write on Nodes, Allocations, Servers).'),
        wgField('Client API key (root admin)', wgPwInput('clientKey'), st.clientKey ? `Saved (${st.clientKey}). Empty = keep it.` : 'Account → API Credentials, on a root admin account.')
      ),
      CRED.pterodactylError ? el('div', { class: 'note sh-warn' }, CRED.pterodactylError) : null,
      el('div', { class: 'form-actions' }, el('button', { class: 'btn btn-primary', type: 'submit' }, st.appKey ? 'Save & test' : 'Connect'), st.checkedAt ? el('span', { class: 'muted small' }, `Last checked ${new Date(st.checkedAt).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })}`) : null)
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await crRun('Connecting to Pterodactyl', 'PUT', '/api/shield/connection', wgFormValues(f));
      if (r && !r.ok && r.fields) markErrors(f, r.fields);
    });
    return f;
  }

  function crCloudflare() {
    const cf = CRED.cloudflare;
    const f = el(
      'form',
      { class: 'card glass', novalidate: true },
      el('div', { class: 'card-title' }, 'Cloudflare'),
      el('p', { class: 'muted small' }, 'Used by the Panel + Wings installer to create DNS records. Token permissions: Zone → Zone → Read and Zone → DNS → Edit.'),
      el('div', { class: 'row row-2' }, wgField('API token', wgPwInput('token'), cf ? `Saved (${cf.token}). Paste a new one to replace it.` : 'Cloudflare → My Profile → API Tokens → Create Token.'), el('div')),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, cf ? 'Replace & test' : 'Save & test'),
        cf ? el('button', { class: 'btn btn-danger', type: 'button', onclick: () => confirm('Remove the Cloudflare token?') && crRun('Removing the Cloudflare token', 'PUT', '/api/credentials/cloudflare', { remove: true }) }, 'Remove') : null
      )
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const r = await crRun('Saving the Cloudflare token', 'PUT', '/api/credentials/cloudflare', wgFormValues(f));
      if (r && !r.ok && r.fields) markErrors(f, r.fields);
    });
    return f;
  }

  function renderCredentials() {
    const root = $('#creds');
    if (!root || !CRED) return;
    if (!CR.forms.ptero) CR.forms.ptero = crPtero();
    if (!CR.forms.cf) CR.forms.cf = crCloudflare();
    const unsorted = CRED.servers.filter((x) => !(x.roles || []).length);
    root.replaceChildren(
      unsorted.length
        ? el(
            'div',
            { class: 'card glass' },
            el('div', { class: 'card-title' }, `Not sorted yet · ${unsorted.length}`),
            el('p', { class: 'muted small' }, 'Logins the panel already had, where it’s not clear what the machine is. Put each one under the right section.'),
            el('table', { class: 'nodes' }, el('thead', {}, el('tr', {}, ['Server', 'Runs', 'Used by', ''].map((h) => el('th', {}, h)))), el('tbody', {}, unsorted.map((x) => crRow(x, null))))
          )
        : null,
      crSection('shield'),
      crSection('node'),
      crSection('panel'),
      CR.forms.ptero,
      CR.forms.cf,
      el(
        'div',
        { class: 'card glass' },
        el('div', { class: 'card-title' }, 'Other logins'),
        el('div', { class: 'small', style: 'line-height:1.9' },
          el('div', {}, el('b', {}, 'This control panel: '), 'the owner password is the ADMIN_PASSWORD setting on Vercel.'),
          el('div', {}, el('b', {}, 'Finance login for your partner: '), 'set in ', el('a', { href: '#/finance' }, 'Finance'), ' → settings.')
        )
      )
    );
  }

  // ---------------------------------------------------------------------------
  // Protection: one-click DDoS protection for Pterodactyl nodes and servers
  // ---------------------------------------------------------------------------
  const SH = { data: null, tab: null, open: null, forms: {}, checks: {}, q: '', nodeFilter: '', statusFilter: '', bulk: null, error: null, byOwner: true, nets: {}, det: {} };

  function shToggle(name, checked, title, hint, attrs = {}) {
    return el(
      'label',
      { class: 'toggle' },
      el('input', { type: 'checkbox', name, checked: Boolean(checked), ...attrs }),
      el('span', { class: 'toggle-ui', 'aria-hidden': 'true' }),
      el('span', {}, el('strong', {}, title), hint ? el('small', { class: 'hint' }, hint) : null)
    );
  }
  const shGw = (id) => (SH.data && SH.data.gateways.find((g) => g.id === id)) || null;
  const shGwOptions = (selected) => [
    el('option', { value: '' }, 'Pick a gateway…'),
    ...SH.data.gateways.map((g) => el('option', { value: g.id, selected: g.id === selected }, `${g.name} (${g.ip})`)),
  ];
  const shTri = (name, value, inheritLabel) =>
    el(
      'select',
      { name },
      el('option', { value: 'inherit', selected: value === null || value === undefined }, inheritLabel),
      el('option', { value: 'on', selected: value === true }, 'On'),
      el('option', { value: 'off', selected: value === false }, 'Off')
    );
  const triVal = (v) => (v === 'on' ? true : v === 'off' ? false : null);

  async function showProtection() {
    $('#view-protection').hidden = false;
    await loadProtection();
  }

  async function loadProtection(fresh) {
    const root = $('#shield');
    if (!SH.data) root.replaceChildren(el('div', { class: 'card glass' }, el('p', { class: 'muted' }, 'Loading nodes and servers from Pterodactyl…')));
    try {
      SH.data = await api('GET', `/api/shield${fresh ? '?fresh=1' : ''}`);
      SH.error = SH.data.error || null;
    } catch (e) {
      SH.error = e.message;
      if (!SH.data) {
        root.replaceChildren(el('div', { class: 'card glass empty' }, el('h3', {}, 'Couldn’t load Protection'), el('p', {}, e.message)));
        return;
      }
    }
    if (!SH.tab) SH.tab = SH.data.connected ? 'overview' : 'connections';
    renderProtection();
  }

  async function shRun(title, method, url, body) {
    const r = await wgRun(title, method, url, body);
    if (r && r.ok) {
      SH.open = null;
      SH.forms = {};
      await loadProtection();
    } else if (r && r.fields) {
      const f = $('.view:not([hidden]) form.sh-open');
      if (f) markErrors(f, r.fields);
    }
    return r;
  }

  function shTabs() {
    const d = SH.data;
    const attention = d.connected ? shAttention().length : 0;
    const tabs = [
      ['overview', 'Overview'],
      ['nodes', `Nodes${d.nodes.length ? ` · ${d.nodes.length}` : ''}`],
      ['servers', `Servers${d.servers.length ? ` · ${d.servers.length}` : ''}`],
      ['connections', 'Connections'],
    ];
    return el(
      'div',
      { class: 'fin-seg sh-tabs', role: 'tablist' },
      tabs.map(([k, label]) =>
        el(
          'button',
          { type: 'button', class: `fin-seg-btn${SH.tab === k ? ' on' : ''}`, role: 'tab', 'aria-selected': String(SH.tab === k), onclick: () => { SH.tab = k; SH.open = null; renderProtection(); } },
          label,
          k === 'overview' && attention ? el('span', { class: 'sh-badge' }, String(attention)) : null
        )
      )
    );
  }

  function shAttention() {
    const d = SH.data;
    const out = [];
    if (d.aliasDrift) out.push({ kind: 'alias', text: `${d.aliasDrift} allocation(s) show customers the wrong address (should be the gateway’s name when protected, the node’s when not).` });
    for (const n of d.nodes) if (n.needsApply) out.push({ kind: 'node', n, text: `Node “${n.name}”: its saved protection isn’t fully applied.` });
    for (const s of d.servers) {
      if (s.needsSync) out.push({ kind: 'sync', s, text: `“${s.name}”: routes don’t match its settings (moved node or changed ports?).` });
      if (s.status === 'bypassed') out.push({ kind: 'bypass', s, text: `“${s.name}” is not protected: ${s.why}` });
      if (s.status !== 'off' && s.profile && s.profile.lastCheck && !s.profile.lastCheck.ok && s.profile.lastCheck.software !== 'other') out.push({ kind: 'config', s, text: `“${s.name}”: ${s.profile.lastCheck.problems[0] || 'config doesn’t match'}` });
    }
    return out;
  }

  function renderProtection() {
    const root = $('#shield');
    if (!root || !SH.data) return;
    const d = SH.data;
    const parts = [shTabs()];
    if (SH.error) parts.push(el('div', { class: 'note sh-warn' }, `Pterodactyl: ${SH.error}`));
    for (const g of d.gatewayErrors || []) parts.push(el('div', { class: 'note sh-warn' }, `Couldn’t read the routes on ${g}. Server status and checks for it use the saved settings instead.`));
    if (!d.connected && SH.tab !== 'connections') SH.tab = 'connections';
    if (SH.tab === 'overview') parts.push(...shOverview());
    else if (SH.tab === 'nodes') parts.push(...shNodes());
    else if (SH.tab === 'servers') parts.push(...shServers());
    else parts.push(...shConnections());
    root.replaceChildren(...parts);
  }

  // ---- overview ----
  function shOverview() {
    const d = SH.data;
    const pn = d.nodes.filter((n) => n.profile && n.profile.protected).length;
    const ps = d.servers.filter((s) => s.status === 'protected').length;
    const partial = d.servers.filter((s) => s.status === 'partial').length;
    const att = shAttention();
    const stats = el(
      'div',
      { class: 'fin-stats sh-stats' },
      el('div', { class: 'card glass fin-stat' }, el('span', {}, 'Nodes protected'), el('b', {}, `${pn} / ${d.nodes.length}`), el('small', { class: 'muted' }, pn ? 'whole port range behind the shield' : 'protect a node in one click')),
      el('div', { class: 'card glass fin-stat' }, el('span', {}, 'Servers protected'), el('b', {}, `${ps} / ${d.servers.length}`), el('small', { class: 'muted' }, partial ? `${partial} only partly (some ports outside)` : 'every port of each server')),
      el('div', { class: `card glass fin-stat${att.length ? ' sh-bad' : ''}` }, el('span', {}, 'Needs attention'), el('b', {}, String(att.length)), el('small', { class: 'muted' }, att.length ? 'see below' : 'all good')),
      el('div', { class: 'card glass fin-stat' }, el('span', {}, 'Gateways'), el('b', {}, String(d.gateways.length)), el('small', { class: 'muted' }, d.gateways.map((g) => g.name).join(', ') || 'add one on the DreamGate page'))
    );
    const attCard = el(
      'div',
      { class: 'card glass' },
      el('div', { class: 'card-title' }, 'Needs attention'),
      att.length
        ? el(
            'table',
            { class: 'nodes compact' },
            el(
              'tbody',
              {},
              att.map((a) =>
                el(
                  'tr',
                  {},
                  el('td', {}, a.text),
                  el(
                    'td',
                    { class: 'actions' },
                    a.kind === 'alias'
                      ? el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => shRun('Syncing IP aliases', 'POST', '/api/shield/aliases/sync') }, 'Sync aliases')
                      : a.kind === 'bypass'
                      ? el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => { SH.tab = 'servers'; SH.q = a.s.name; openDetails(a.s); } }, 'Details')
                      : a.kind === 'node'
                      ? el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => { SH.tab = 'nodes'; SH.open = `node:${a.n.id}`; renderProtection(); } }, 'Open')
                      : a.kind === 'sync'
                        ? el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => shRun(`Syncing ${a.s.name}`, 'POST', `/api/shield/servers/${a.s.id}/sync`) }, 'Sync')
                        : a.s.profile.lastCheck.fixable === false
                          ? el('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => { SH.tab = 'servers'; SH.q = a.s.name; openDetails(a.s); } }, 'Details')
                          : el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => { SH.tab = 'servers'; SH.q = a.s.name; openDetails(a.s); } }, 'Details')
                  )
                )
              )
            )
          )
        : el('p', { class: 'muted' }, 'Nothing to fix. Use “Check everything” to compare the gateways with what’s saved here.')
    );
    const log = el(
      'div',
      { class: 'card glass' },
      el('div', { class: 'card-title' }, 'Activity'),
      d.log.length
        ? el(
            'table',
            { class: 'nodes compact' },
            el(
              'tbody',
              {},
              d.log.map((x) =>
                el(
                  'tr',
                  {},
                  el('td', { class: 'muted small', style: 'white-space:nowrap' }, new Date(x.ts).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })),
                  el('td', {}, el('b', {}, x.target)),
                  el('td', { class: x.ok ? '' : 'sh-badtext' }, x.detail)
                )
              )
            )
          )
        : el('p', { class: 'muted' }, 'Nothing yet.')
    );
    return [stats, autoCard(), attCard, log];
  }

  // ---- auto-protect: every new server protected, shown as the gateway's name, config fixed ----
  function autoCard() {
    const d = SH.data;
    const st = d.settings;
    const a = st.auto || {};
    const gwId = a.gatewayId || (d.gateways[0] && d.gateways[0].id) || '';
    const gw = shGw(gwId);
    const shown = (gw && gw.shownAs) || 'aegis.dreamnodes.cloud';
    const last = a.lastRun;
    const when = (t) => new Date(t).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' });
    const f = el(
      'form',
      { class: 'card glass sh-open', novalidate: true },
      el(
        'div',
        { class: 'card-title' },
        'Auto-protect ',
        el('span', { class: `pill ${a.enabled ? 'success' : ''}`, style: 'margin-left:8px' }, a.enabled ? 'On' : 'Off')
      ),
      el(
        'p',
        { class: 'muted small' },
        'Every 2 minutes, without anyone clicking: new servers are put behind the gateway, customers see the gateway’s name instead of the node’s IP, and server configs are set to accept what the gateway sends (proxy-protocol, Velocity, Geyser). A server is only restarted when players can’t join it as it is. Anything that can’t be fixed safely is listed here for you.'
      ),
      !st.panelSsh ? el('div', { class: 'note sh-warn' }, 'To show customers the gateway’s name, pick the server that runs the Pterodactyl panel on the ', el('a', { href: '#/credentials' }, 'Credentials page'), '.') : null,
      !st.clientKey ? el('div', { class: 'note sh-warn' }, 'Config fixes need a Client API key from a root admin (Connections tab).') : null,
      el(
        'div',
        { class: 'row row-2' },
        wgField('Gateway new servers go behind', el('select', { name: 'gatewayId' }, shGwOptions(gwId)), 'Its timer asks this panel to check every 2 minutes.'),
        wgField('Customers see', wgInput('shownAs', { class: 'mono', value: shown, placeholder: 'aegis.dreamnodes.cloud' }), 'DNS A record → the gateway’s IP, grey cloud.')
      ),
      shToggle('fixConfigs', a.fixConfigs !== false, 'Fix server configs automatically', 'proxy-protocol / haproxy-protocol / Geyser whitelist. Vanilla and Fabric servers get real IP off instead, so players can always join.'),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, a.enabled ? 'Save' : 'Turn on'),
        el('button', { class: 'btn btn-outline', type: 'button', onclick: () => shRun('Auto-protect: preview', 'POST', '/api/shield/auto/run', { dryRun: true }) }, 'Preview'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => shRun('Auto-protect: running now', 'POST', '/api/shield/auto/run', {}) }, 'Run now'),
        a.enabled ? el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => shRun('Turning auto-protect off', 'PUT', '/api/shield/auto', { enabled: false, gatewayId: gwId }) }, 'Turn off') : null
      ),
      last
        ? el(
            'div',
            { style: 'margin-top:14px' },
            el('p', { class: last.ok ? 'muted small' : 'small sh-badtext' }, `Last run ${when(last.at)} (${Math.round((last.ms || 0) / 100) / 10}s): ${last.summary}`),
            (last.actions || []).length
              ? el(
                  'table',
                  { class: 'nodes compact' },
                  el('tbody', {}, last.actions.slice(0, 12).map((x) => el('tr', {}, el('td', { class: x.kind === 'warn' ? 'sh-badtext small' : 'small' }, x.kind === 'warn' ? 'Needs you' : x.done ? 'Done' : 'Planned'), el('td', {}, el('b', {}, x.target)), el('td', { class: 'small' }, x.text))))
                )
              : null
          )
        : null
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      await shRun('Turning auto-protect on', 'PUT', '/api/shield/auto', { enabled: true, gatewayId: v.gatewayId, shownAs: v.shownAs, fixConfigs: v.fixConfigs });
    });
    return f;
  }

  // ---- nodes ----
  function nodeForm(n) {
    const p = n.profile || {};
    const f = el(
      'form',
      { class: 'inline-form sh-open', novalidate: true },
      el('h3', {}, p.protected ? `Protection for ${n.name}` : `Protect ${n.name}`),
      el(
        'div',
        { class: 'row row-3' },
        wgField('Gateway', el('select', { name: 'gatewayId' }, shGwOptions(p.gatewayId)), 'Players connect to this gateway’s IP. Change it to move the node to another gateway.'),
        wgField('Node address', wgInput('address', { value: p.address || n.address || '', placeholder: '34.131.69.55' }), 'The node’s public IP. DreamGate forwards players here.'),
        wgField('Port range', wgInput('range', { value: p.range || '25500-40000', placeholder: '25500-40000' }), 'Every port in it goes to the same port on the node.')
      ),
      el(
        'div',
        { class: 'row row-2 sh-toggles' },
        shToggle('javaRealIp', p.javaRealIp !== undefined ? p.javaRealIp : true, 'Java real player IP', 'Servers need proxy-protocol on; Check config sets it for you. You can switch it off per server.'),
        shToggle('udp', p.udp !== false, 'Forward UDP', 'Bedrock (Geyser) and Simple Voice Chat.'),
        shToggle('bedrockRealIp', Boolean(p.bedrockRealIp), 'Bedrock real player IP', 'Every Geyser in the range must trust the shield. Usually better per server.'),
        shToggle('anyTcp', p.anyTcp !== false, 'Any TCP too', 'Web maps, Votifier and plugin ports pass through as plain TCP.'),
        shToggle('firewall', Boolean(p.firewall), 'Lock the node’s firewall', p.ssh ? 'Only the gateway (and private networks) can reach the range. Uses the login linked on the Credentials page.' : 'Blocks direct attacks on the node. Link a login for this node on the Credentials page first.')
      ),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, p.protected ? 'Apply changes' : 'Protect node'),
        el('a', { class: 'btn btn-ghost', href: '#/credentials' }, p.ssh ? 'Change node login' : 'Link a node login'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { SH.open = null; delete SH.forms[`node:${n.id}`]; renderProtection(); } }, 'Cancel')
      )
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      const moving = p.protected && p.gatewayId && v.gatewayId !== p.gatewayId;
      if (moving && !confirm(`Move ${n.name} from ${(shGw(p.gatewayId) || {}).name || 'its gateway'} to ${(shGw(v.gatewayId) || {}).name}?\n\nThe new route comes up first, then the old one is removed. Players using the old IP must switch to the new one.`)) return;
      if (v.firewall && !p.firewall && !confirm(`Lock ${n.name}'s firewall?\n\nAfter this, ports ${v.range} only accept connections from the gateway and private networks. Anyone joining the node's own IP directly is blocked.`)) return;
      await shRun(`${p.protected ? (moving ? 'Moving' : 'Updating') : 'Protecting'} ${n.name}`, 'POST', `/api/shield/nodes/${n.id}/protect`, v);
    });
    return f;
  }

  function addrForm(n) {
    const f = el(
      'form',
      { class: 'inline-form sh-open', novalidate: true },
      el('h3', {}, `Address of ${n.name}`),
      el('p', { class: 'muted small' }, 'The node’s public IP that DreamGate forwards players to. Protection uses it to tell which gateway routes reach which server.'),
      el('div', { class: 'row row-3' }, wgField('Node address', wgInput('address', { value: n.address || '', placeholder: '34.131.69.55' }))),
      el('div', { class: 'form-actions' }, el('button', { class: 'btn btn-primary', type: 'submit' }, 'Save'), el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { SH.open = null; renderProtection(); } }, 'Cancel'))
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      await shRun(`Saving the address of ${n.name}`, 'PUT', `/api/shield/nodes/${n.id}/address`, wgFormValues(f));
    });
    return f;
  }

  function shNodes() {
    const d = SH.data;
    if (!d.nodes.length) return [el('div', { class: 'card glass empty' }, el('h3', {}, 'No nodes'), el('p', {}, 'Pterodactyl has no nodes yet.'))];
    if (!d.gateways.length) return [el('div', { class: 'card glass empty' }, el('h3', {}, 'Add a gateway first'), el('p', {}, 'Protection runs through DreamGate. Add your protected VPS on the DreamGate page, then come back.'), el('a', { class: 'btn btn-primary', href: '#/gateway' }, 'Open DreamGate'))];
    const rows = [];
    for (const n of d.nodes) {
      const p = n.profile;
      const on = p && p.protected;
      rows.push(
        el(
          'tr',
          {},
          el(
            'td',
            {},
            el('div', { style: 'font-weight:600' }, n.name),
            el('div', { class: 'muted small mono' }, n.fqdn),
            el(
              'div',
              { class: 'muted small' },
              'address ',
              el('b', { class: 'mono' }, n.address || 'unknown'),
              n.addressSource && n.addressSource !== 'saved' ? ` (from ${n.addressSource})` : '',
              ' · ',
              el('a', { href: '#', onclick: (e) => { e.preventDefault(); SH.open = `addr:${n.id}`; renderProtection(); } }, 'change')
            )
          ),
          el('td', {}, String(n.servers)),
          el(
            'td',
            {},
            el('span', { class: `pill ${on ? (n.needsApply ? 'failed' : 'success') : n.detected ? 'running' : ''}` }, on ? (n.needsApply ? 'apply needed' : 'protected') : n.detected ? 'protected by hand' : 'not protected'),
            !on && n.detected ? el('div', { class: 'muted small', style: 'margin-top:6px' }, 'route ', el('b', { class: 'mono' }, `${n.detected.route.port} → ${n.detected.route.backend}`), ` on ${n.detected.gatewayName}`) : null,
            on ? el('div', { class: 'muted small', style: 'margin-top:6px' }, 'via ', el('b', {}, n.gateway ? `${n.gateway.name} (${n.gateway.ip})` : 'missing gateway')) : null,
            on ? el('div', { class: 'muted small mono' }, `${p.range} → ${p.address}`) : null
          ),
          el(
            'td',
            {},
            on
              ? el(
                  'div',
                  { class: 'chips', style: 'margin-top:0' },
                  el('span', { class: `chip${p.javaRealIp ? ' main' : ''}` }, `Java IP ${p.javaRealIp ? 'on' : 'off'}`),
                  p.udp ? el('span', { class: `chip${p.bedrockRealIp ? ' main' : ''}` }, `UDP · Bedrock IP ${p.bedrockRealIp ? 'on' : 'off'}`) : el('span', { class: 'chip' }, 'no UDP'),
                  p.firewall ? el('span', { class: 'chip used' }, 'firewall locked') : el('span', { class: 'chip' }, 'firewall open'),
                  n.gateway ? el('span', { class: 'chip' }, `shown as ${(SH.data.settings.shownAs || {})[n.gateway.id] || n.gateway.ip}`) : null
                )
              : el('span', { class: 'muted small' }, '—')
          ),
          el(
            'td',
            { class: 'actions' },
            !on && n.detected
              ? el(
                  'button',
                  {
                    class: 'btn btn-primary btn-sm',
                    type: 'button',
                    title: 'Use this existing route as the node’s protection. Nothing changes on the gateway.',
                    onclick: () => shRun(`Adopting the existing route for ${n.name}`, 'POST', `/api/shield/nodes/${n.id}/adopt`, { gatewayId: n.detected.gatewayId, port: n.detected.route.port }),
                  },
                  'Adopt'
                )
              : null,
            el('button', { class: `btn ${on || n.detected ? 'btn-ghost' : 'btn-primary'} btn-sm`, type: 'button', onclick: () => { SH.open = `node:${n.id}`; renderProtection(); } }, on ? 'Settings' : 'Protect'),
            on
              ? el(
                  'button',
                  {
                    class: 'btn btn-danger btn-sm',
                    type: 'button',
                    onclick: () => {
                      if (!confirm(`Remove protection from ${n.name}?\n\nIts route on ${n.gateway ? n.gateway.name : 'the gateway'} is deleted, so players can no longer join through the shield${p.firewall ? ', and the firewall lock is lifted' : ''}.`)) return;
                      shRun(`Removing protection from ${n.name}`, 'DELETE', `/api/shield/nodes/${n.id}/protect`);
                    },
                  },
                  'Remove'
                )
              : null
          )
        )
      );
      if (SH.open === `node:${n.id}`) {
        if (!SH.forms[SH.open]) SH.forms[SH.open] = nodeForm(n);
        rows.push(el('tr', { class: 'sh-formrow' }, el('td', { colspan: '5' }, SH.forms[SH.open])));
      } else if (SH.open === `addr:${n.id}`) {
        if (!SH.forms[SH.open]) SH.forms[SH.open] = addrForm(n);
        rows.push(el('tr', { class: 'sh-formrow' }, el('td', { colspan: '5' }, SH.forms[SH.open])));
      }
    }
    return [
      el(
        'div',
        { class: 'card glass' },
        el('div', { class: 'card-title' }, 'Nodes'),
        el('p', { class: 'muted small' }, 'Protecting a node puts its whole port range behind a gateway with one route. Servers on it are covered right away; use the Servers tab to change real-IP settings for one server or to fix its config.'),
        el('table', { class: 'nodes' }, el('thead', {}, el('tr', {}, el('th', {}, 'Node'), el('th', {}, 'Servers'), el('th', {}, 'Protection'), el('th', {}, 'Settings'), el('th', {}))), el('tbody', {}, rows))
      ),
    ];
  }

  // ---- servers ----
  function serverForm(s) {
    const p = s.profile || {};
    const node = SH.data.nodes.find((n) => n.id === s.node);
    const nodeOn = node && node.profile && node.profile.protected;
    const mode = el(
      'select',
      { name: 'mode' },
      el('option', { value: 'inherit', selected: (p.mode || 'inherit') === 'inherit' }, nodeOn ? `Use its node’s protection (${node.name})` : `Use its node’s protection (${node ? node.name : 'node'} isn’t protected)`),
      el('option', { value: 'own', selected: p.mode === 'own' }, 'Protect this server on its own')
    );
    const own = el(
      'div',
      { class: 'row row-2' },
      wgField('Gateway', el('select', { name: 'gatewayId' }, shGwOptions(p.gatewayId)), 'Only this server’s ports get routes on it.'),
      wgField('Node address', wgInput('address', { value: p.address || (node && node.profile && node.profile.address) || '', placeholder: '34.131.69.55' }), 'The public IP of the node this server runs on.')
    );
    const sync = () => (own.hidden = mode.value !== 'own');
    mode.addEventListener('change', sync);
    sync();
    const roleSel = el(
      'select',
      { name: 'role' },
      el('option', { value: '', selected: !p.role }, 'Auto-detect'),
      Object.entries(SH.data.roles).map(([k, label]) => el('option', { value: k, selected: p.role === k }, label))
    );
    const nodeJava = nodeOn ? (node.profile.javaRealIp ? 'on' : 'off') : 'on';
    const nodeBed = nodeOn ? (node.profile.bedrockRealIp ? 'on' : 'off') : 'off';
    const f = el(
      'form',
      { class: 'inline-form sh-open', novalidate: true },
      el('h3', {}, `Protection for ${s.name}`),
      el('div', { class: 'row row-2' }, wgField('Protection', mode), wgField('What this server is', roleSel, 'Decides which real-IP setting its config needs. Auto works for most.')),
      own,
      el(
        'div',
        { class: 'row row-2' },
        wgField('Java real player IP', shTri('javaRealIp', p.javaRealIp, `Same as node (${nodeJava})`), 'Off for a backend that only its Velocity connects to.'),
        wgField('Bedrock real player IP', shTri('bedrockRealIp', p.bedrockRealIp, `Same as node (${nodeBed})`), 'On if this server runs Geyser and you want Bedrock players’ IPs.')
      ),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Save & apply'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { SH.open = null; delete SH.forms[`srv:${s.id}`]; renderProtection(); } }, 'Cancel')
      )
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      await shRun(`Saving ${s.name}`, 'PUT', `/api/shield/servers/${s.id}`, { ...v, javaRealIp: triVal(v.javaRealIp), bedrockRealIp: triVal(v.bedrockRealIp) });
    });
    return f;
  }

  async function shCheck(s, quiet) {
    const r = quiet
      ? await fetch(`/api/shield/servers/${s.id}/check`, { credentials: 'same-origin' }).then((x) => x.json()).catch((e) => ({ ok: false, error: e.message }))
      : await wgRun(`Checking ${s.name}`, 'GET', `/api/shield/servers/${s.id}/check`);
    if (r) SH.checks[s.id] = r.ok ? r.result : { error: r.error };
    if (r && r.ok && s.profile !== undefined) {
      s.profile = { ...(s.profile || {}), lastCheck: { ok: r.result.ok, fixable: r.result.fixable, problems: r.result.problems, software: r.result.software, role: r.result.role } };
    }
    if (!quiet) {
      SH.open = `check:${s.id}`;
      renderProtection();
    }
    return r;
  }

  async function shFix(s) {
    if (!confirm(`Fix ${s.name}'s config so it matches DreamGate?\n\nThe changed file is backed up as .dn-backup, and the server restarts if it's running.`)) return;
    const r = await wgRun(`Fixing ${s.name}`, 'POST', `/api/shield/servers/${s.id}/fix`, { restart: true });
    if (r && r.ok) {
      delete SH.checks[s.id];
      await loadProtection();
    }
  }

  function checkPanel(s) {
    const c = SH.checks[s.id];
    if (!c) return null;
    if (c.error) return el('div', { class: 'note sh-warn' }, c.error);
    if (c.software === 'other') return el('div', { class: 'inline-form' }, el('p', { class: 'muted' }, c.note), el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { SH.open = null; renderProtection(); } }, 'Close'));
    const SW = { paper: 'Paper', 'paper-legacy': 'Paper (old, paper.yml)', velocity: 'Velocity', spigot: 'Spigot / vanilla', unknown: 'unknown' };
    const val = (v) => (v === true ? 'true' : v === false ? 'false' : v === 'partial' ? 'partly' : 'not found');
    const rows = [];
    if (c.java && c.java.file) rows.push(['Java', `${c.java.file} → ${c.java.setting}`, val(c.java.current), String(c.java.expected), c.java.current === c.java.expected]);
    if (c.bedrock) rows.push(['Bedrock (Geyser)', `${c.bedrock.file} (${c.bedrock.format} config)`, val(c.bedrock.current), String(c.bedrock.expected), c.bedrock.current === c.bedrock.expected]);
    return el(
      'div',
      { class: 'inline-form' },
      el('h3', {}, `Config of ${s.name}`, ' ', el('span', { class: `pill ${c.ok ? 'success' : 'failed'}` }, c.ok ? 'matches DreamGate' : 'mismatch')),
      el('p', { class: 'muted small' }, `${SW[c.software] || c.software} · ${SH.data.roles[c.role] || c.role}${c.guessedRole !== c.role ? ` (auto-detect says: ${SH.data.roles[c.guessedRole]})` : ''} · ${c.protected ? `the gateway sends: Java real IP ${c.want.javaRealIp ? 'on' : 'off'}, Bedrock real IP ${c.want.bedrockRealIp ? 'on' : 'off'}${c.want.source === 'live' ? ' (read from the live routes)' : ' (saved settings: gateway unreachable)'}` : 'no gateway route reaches it, so no PROXY header is sent'}`),
      rows.length
        ? el(
            'table',
            { class: 'nodes compact' },
            el('thead', {}, el('tr', {}, el('th', {}, 'Edition'), el('th', {}, 'Setting'), el('th', {}, 'Now'), el('th', {}, 'Needs'))),
            el('tbody', {}, rows.map(([a, b, cur, need, good]) => el('tr', {}, el('td', {}, a), el('td', { class: 'mono' }, b), el('td', { class: good ? '' : 'sh-badtext' }, cur), el('td', {}, need))))
          )
        : null,
      c.problems.length ? el('ul', { class: 'sh-problems' }, c.problems.map((p) => el('li', {}, p))) : null,
      el(
        'div',
        { class: 'form-actions' },
        !c.ok && ((c.java && c.java.fixable && c.java.current !== c.java.expected) || (c.bedrock && c.bedrock.fixable && c.bedrock.current !== c.bedrock.expected))
          ? el('button', { class: 'btn btn-primary', type: 'button', onclick: () => shFix(s) }, 'Fix it (restarts the server)')
          : null,
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { SH.open = null; renderProtection(); } }, 'Close')
      )
    );
  }

  async function shBulk(kind) {
    const list = shFilteredServers().filter((s) => s.status !== 'off' && !s.suspended);
    if (!list.length) return toast('No protected servers in this list');
    if (kind === 'fix') {
      const bad = list.filter((s) => s.profile && s.profile.lastCheck && !s.profile.lastCheck.ok && s.profile.lastCheck.fixable && s.profile.savedSetup);
      const unsaved = list.filter((s) => s.profile && s.profile.lastCheck && !s.profile.lastCheck.ok && s.profile.lastCheck.fixable && !s.profile.savedSetup).length;
      if (!bad.length) return toast(unsaved ? `Open Details and save the setup of each server first (${unsaved} not saved yet)` : 'Nothing to fix: run “Check all” first');
      if (!confirm(`Fix ${bad.length} server(s) using the setup saved for each?${unsaved ? `\n\n${unsaved} server(s) without a saved setup are skipped.` : ''}\n\nChanged files are backed up as .dn-backup, and running servers restart.`)) return;
      for (const [i, s] of bad.entries()) {
        SH.bulk = `Fixing ${i + 1} / ${bad.length}: ${s.name}`;
        renderProtection();
        await wgRun(`Fixing ${s.name} (${i + 1}/${bad.length})`, 'POST', `/api/shield/servers/${s.id}/apply`, {});
      }
    } else {
      for (const [i, s] of list.entries()) {
        SH.bulk = `Checking ${i + 1} / ${list.length}: ${s.name}`;
        renderProtection();
        SH.det[s.id] = {};
        await openDetails(s, true);
      }
    }
    SH.bulk = null;
    await loadProtection();
  }

  function shFilteredServers() {
    const q = SH.q.trim().toLowerCase();
    return SH.data.servers.filter(
      (s) =>
        (!q || s.name.toLowerCase().includes(q) || s.ports.some((p) => String(p).includes(q)) || ((SH.data.owners || []).find((o) => o.id === s.user) || { username: '' }).username.toLowerCase().includes(q)) &&
        (!SH.nodeFilter || String(s.node) === SH.nodeFilter) &&
        (!SH.statusFilter || (SH.statusFilter === 'attention' ? s.needsSync || s.status === 'bypassed' || (s.profile && s.profile.lastCheck && !s.profile.lastCheck.ok) : SH.statusFilter === 'off' ? s.status === 'off' || s.status === 'bypassed' : s.status === SH.statusFilter))
    );
  }

  // ---- server details: pick the setup, see its guide as a live checklist, fix ----
  function detBody(id) {
    const st = SH.det[id];
    const b = { setup: st.setup };
    if (st.proxyId) b.proxyId = st.proxyId;
    if (st.backendIds) b.backendIds = st.backendIds;
    if (st.secret) b.secret = st.secret;
    return b;
  }
  async function openDetails(s, quiet) {
    SH.det[s.id] = SH.det[s.id] || {};
    const st = SH.det[s.id];
    st.loading = true;
    if (!quiet) {
      SH.open = `det:${s.id}`;
      renderProtection();
    }
    const r = await fetch(`/api/shield/servers/${s.id}/details`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(detBody(s.id)), credentials: 'same-origin' })
      .then((x) => x.json())
      .catch((e) => ({ ok: false, error: e.message }));
    st.loading = false;
    if (r.ok) {
      st.data = r.result;
      st.error = null;
      st.setup = r.result.setup;
      if (r.result.proxy && r.result.proxy.id !== s.id) st.proxyId = r.result.proxy.id;
      if (r.result.proxy && r.result.proxy.id === s.id) st.backendIds = r.result.backends.map((b) => b.id);
      s.profile = { ...(s.profile || {}), lastCheck: { ok: r.result.counts.todo === 0, fixable: r.result.counts.fixable > 0, setup: r.result.setup, software: r.result.server.software, problems: r.result.steps.filter((x) => x.status === 'todo').map((x) => x.title) } };
    } else st.error = r.error;
    if (!quiet) renderProtection();
    return r;
  }
  async function detApply(s, stepIds) {
    const st = SH.det[s.id];
    const n = stepIds ? stepIds.length : st.data.counts.fixable;
    if (n && !confirm(`Apply ${n} change(s)?\n\nChanged files are backed up as .dn-backup, and changed servers restart${st.data.proxy ? ' (backends first, then the proxy)' : ''}.`)) return;
    const r = await wgRun(`${n ? 'Applying' : 'Saving'} ${st.data.setups[st.setup].title} for ${s.name}`, 'POST', `/api/shield/servers/${s.id}/apply`, { ...detBody(s.id), stepIds: stepIds || undefined, saveOnly: !n });
    if (r && r.ok) {
      st.data = r.result;
      await loadProtection();
      SH.open = `det:${s.id}`;
      renderProtection();
    }
  }
  const STEP_ICON = { ok: '✓', todo: '✗', manual: '!', info: 'i' };
  function detailsPanel(s) {
    const st = SH.det[s.id] || {};
    const close = el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { SH.open = null; renderProtection(); } }, 'Close');
    if (st.error) return el('div', { class: 'inline-form' }, el('div', { class: 'note sh-warn' }, st.error), close);
    if (!st.data) return el('div', { class: 'inline-form' }, el('p', { class: 'muted' }, el('span', { class: 'dot live', style: 'margin-right:8px' }), `Reading ${s.name}’s files and the gateway routes…`));
    const d = st.data;
    const sv = d.server;
    const reload = () => openDetails(s);

    // what we know
    const facts = el(
      'div',
      { class: 'sh-facts' },
      el('div', {}, el('span', {}, 'Owner'), el('b', {}, d.owner ? d.owner.username : '—')),
      el('div', {}, el('span', {}, 'Node · ports'), el('b', {}, `${sv.node} · ${sv.ports.join(', ')}`)),
      el('div', {}, el('span', {}, 'Software'), el('b', {}, { velocity: 'Velocity', paper: 'Paper', 'paper-legacy': 'Paper (old)', spigot: 'Spigot / vanilla', other: 'not Minecraft', unknown: 'unknown' }[sv.software] || sv.software)),
      el('div', {}, el('span', {}, 'Gateway route'), el('b', {}, sv.route.reached ? `${sv.route.gateways.join(', ')} · Java IP ${sv.route.javaRealIp ? 'on' : 'off'}${sv.route.udp ? ` · Bedrock IP ${sv.route.bedrockRealIp ? 'on' : 'off'}` : ''}` : 'none reaches it')),
      el('div', {}, el('span', {}, 'Customers are shown'), el('b', {}, sv.join.length ? sv.join.map((j) => `${j.host}${j.ips && j.ips[0] !== j.host ? ` → ${j.ips.join(', ')}` : ''}${j.gateway ? ' ✓' : ' ✗'}`).join(', ') : 'no alias'))
    );

    // which setup
    const choices = el(
      'div',
      { class: 'sh-setups' },
      Object.entries(d.setups).map(([k, v]) =>
        el(
          'button',
          { type: 'button', class: `sh-setup${d.setup === k ? ' on' : ''}`, onclick: () => { st.setup = k; st.data = null; renderProtection(); reload(); } },
          el('b', {}, v.title, k === d.suggested ? el('span', { class: 'chip', style: 'margin-left:8px' }, 'suggested') : null, k === d.savedSetup ? el('span', { class: 'chip main', style: 'margin-left:6px' }, 'saved') : null),
          el('small', {}, v.text)
        )
      )
    );
    const extras = [];
    if (d.setup === 'network-local' && sv.software === 'velocity') {
      const owned = d.candidates.backends.filter((x) => x.owner);
      const others = d.candidates.backends.filter((x) => !x.owner);
      const box = (x) =>
        el('label', { class: 'fin-check' }, el('input', { type: 'checkbox', checked: d.backends.some((b) => b.id === x.id), onchange: (e) => { const cur = new Set(d.backends.map((b) => b.id)); e.target.checked ? cur.add(x.id) : cur.delete(x.id); st.backendIds = [...cur]; reload(); } }), ` ${x.name} · ${x.ports.join(', ')}${x.software && x.software !== 'paper' ? ` (${x.software})` : ''}`);
      extras.push(
        el(
          'div',
          { class: 'field' },
          el('span', {}, 'Its Paper backends'),
          owned.length ? owned.map(box) : el('small', { class: 'hint' }, 'This owner has no other servers.'),
          others.length ? el('details', { class: 'sh-more' }, el('summary', {}, `Servers of other owners (${others.length})`), others.map(box)) : null
        )
      );
    } else if (d.setup === 'network-local') {
      extras.push(
        wgField(
          'Its Velocity proxy (on DreamNodes)',
          el('select', { onchange: (e) => { st.proxyId = Number(e.target.value) || null; reload(); } }, el('option', { value: '' }, 'Pick the proxy…'), d.candidates.proxies.map((x) => el('option', { value: String(x.id), selected: d.proxy && d.proxy.id === x.id }, `${x.name} · ${x.ports.join(', ')}`)))
        )
      );
    } else if (d.setup === 'network-remote') {
      const inp = wgPwInput('secret');
      inp.querySelector('input').placeholder = d.hasSecret ? 'Saved — paste a new one to change' : 'From forwarding.secret on their Velocity';
      inp.querySelector('input').addEventListener('change', (e) => { st.secret = e.target.value.trim(); reload(); });
      extras.push(wgField('Customer’s forwarding secret', inp, 'Used to set and check velocity.secret on this server. Stored encrypted.'));
    }

    // the guide, as a checklist
    const rows = d.steps.map((x) =>
      x.group
        ? el('tr', { class: 'sh-stepgroup' }, el('td', { colspan: '4' }, x.title))
        : el(
            'tr',
            { class: `sh-step ${x.status}` },
            el('td', { class: 'sh-ico' }, el('span', {}, STEP_ICON[x.status])),
            el(
              'td',
              {},
              el('div', { class: 'sh-step-title' }, x.title),
              x.detail ? el('div', { class: 'muted small' }, x.detail) : null,
              x.copy ? el('div', { class: 'sh-copy mono' }, x.copy, el('button', { type: 'button', class: 'icon-btn inline', title: 'Copy', html: ICONS.copy, onclick: () => copy(x.copy) })) : null
            ),
            el('td', { class: 'mono small' }, x.now != null ? el('div', {}, el('span', { class: 'muted' }, 'now '), x.now) : null, x.need != null && x.status !== 'ok' ? el('div', {}, el('span', { class: 'muted' }, 'needs '), x.need) : null),
            el(
              'td',
              { class: 'actions' },
              x.status === 'todo' && x.edit
                ? el('button', { class: `btn ${x.careful ? 'btn-danger' : 'btn-outline'} btn-sm`, type: 'button', title: x.careful || '', onclick: () => (!x.careful || confirm(`${x.title}\n\n${x.careful}\n\nDo it now?`)) && detApply(s, [x.id]) }, x.careful ? 'Fix (careful)' : 'Fix')
                : null
            )
          )
    );
    const c = d.counts;
    return el(
      'div',
      { class: 'inline-form sh-details' },
      el('h3', {}, `${sv.name}`, ' ', el('span', { class: `pill ${c.todo ? 'failed' : 'success'}` }, c.todo ? `${c.todo} to do` : 'all set')),
      facts,
      el('div', { class: 'card-title', style: 'margin-top:16px' }, 'How is this server set up?'),
      choices,
      extras.length ? el('div', { class: 'row row-2', style: 'margin-top:12px' }, extras) : null,
      el('div', { class: 'card-title', style: 'margin-top:18px' }, `Guide: ${d.setups[d.setup].title}`),
      st.loading ? el('p', { class: 'muted small' }, 'Updating…') : null,
      el('table', { class: 'nodes compact sh-steps' }, el('tbody', {}, rows)),
      el(
        'div',
        { class: 'form-actions' },
        c.fixable ? el('button', { class: 'btn btn-primary', type: 'button', onclick: () => detApply(s) }, `Fix all ${c.fixable} & restart`) : null,
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => detApply(s, []) }, d.savedSetup === d.setup ? 'Saved' : 'Save this setup'),
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: reload }, 'Re-check'),
        close
      ),
      c.manual ? el('p', { class: 'muted small' }, `${c.manual} step(s) need you or the customer (marked !). Copy the lines shown.`) : null
    );
  }

  function serverRow(s) {
    const d = SH.data;
    const lv = s.live || {};
    const lc = s.profile && s.profile.lastCheck;
    const own = s.profile && s.profile.mode === 'own';
    const reached = s.status !== 'off' && s.status !== 'bypassed';
    const ovJ = s.profile && s.profile.javaRealIp !== null && s.profile.javaRealIp !== undefined;
    const ovB = s.profile && s.profile.bedrockRealIp !== null && s.profile.bedrockRealIp !== undefined;
    const how = !reached ? null : s.managed ? (own ? 'on its own via ' : 'by its node via ') : 'by a hand-made route via ';
    return el(
      'tr',
      {},
      el('td', {}, el('div', { style: 'font-weight:600' }, s.name, s.suspended ? el('span', { class: 'chip bad', style: 'margin-left:8px' }, 'suspended') : null), el('div', { class: 'muted small' }, s.nodeName)),
      el(
        'td',
        { class: 'mono' },
        s.ports.join(', ') || '—',
        s.aliases.length ? el('div', { class: 'muted small' }, `shown as ${s.aliases.join(', ')}`) : null,
        s.aliasWant && s.aliasWant.length && s.aliasWant.join() !== s.aliases.join() ? el('div', { class: 'small', style: 'color:#fcd34d' }, `should be ${s.aliasWant.join(', ')}`) : null
      ),
      el(
        'td',
        {},
        el('span', { class: `pill ${s.status === 'bypassed' ? 'failed' : s.status === 'protected' ? (s.needsSync ? 'failed' : 'success') : s.status === 'partial' ? 'running' : ''}` }, s.status === 'bypassed' ? 'not protected' : s.needsSync ? 'sync needed' : s.status === 'protected' ? 'protected' : s.status === 'partial' ? 'partly' : 'not protected'),
        s.status === 'bypassed'
          ? el('div', { class: 'small sh-why' }, s.why, el('div', { class: 'muted' }, `A route on ${(lv.gateways || []).join(', ') || 'a gateway'} is ready for it.`))
          : how
            ? el('div', { class: 'muted small', style: 'margin-top:6px' }, how, el('b', {}, (lv.gateways || []).join(', ') || (s.gateway ? s.gateway.name : '?')))
            : null
      ),
      el(
        'td',
        {},
        reached
          ? el(
              'div',
              { class: 'chips', style: 'margin-top:0' },
              lv.conflict
                ? el('span', { class: 'chip bad', title: lv.conflict }, 'Java IP: routes disagree')
                : el('span', { class: `chip${lv.javaRealIp ? ' main' : ''}`, title: ovJ ? 'Set for this server' : 'What the gateway sends' }, `Java IP ${lv.javaRealIp ? 'on' : 'off'}${ovJ && !own ? ' *' : ''}`),
              lv.udp ? el('span', { class: `chip${lv.bedrockRealIp ? ' main' : ''}`, title: ovB ? 'Set for this server' : 'What the gateway sends' }, `Bedrock IP ${lv.bedrockRealIp ? 'on' : 'off'}${ovB && !own ? ' *' : ''}`) : null
            )
          : el('span', { class: 'muted small' }, '—')
      ),
      el(
        'td',
        {},
        !lc
          ? el('span', { class: 'muted small' }, 'not checked')
          : lc.software === 'other' || lc.setup === 'other'
            ? el('span', { class: 'muted small', title: 'No Minecraft files: a bot, app, or a server never started' }, 'not Minecraft')
            : lc.ok
              ? el('span', { class: 'chip main', title: lc.setup && SH.data.setups && SH.data.setups[lc.setup] ? SH.data.setups[lc.setup].title : '' }, '✓ all set')
              : el('span', { class: 'chip bad', title: (lc.problems || []).join('\n') }, `⚠ ${(lc.problems || []).length || ''} to do`.replace('  ', ' '))
      ),
      el(
        'td',
        { class: 'actions' },
        s.needsSync ? el('button', { class: 'btn btn-outline btn-sm', type: 'button', onclick: () => shRun(`Syncing ${s.name}`, 'POST', `/api/shield/servers/${s.id}/sync`) }, 'Sync') : null,
        el('button', { class: 'btn btn-outline btn-sm', type: 'button', disabled: !d.settings.clientKey || s.suspended, title: d.settings.clientKey ? 'Setup guide for this server: what it needs, what it has, fix it' : 'Add a Client API key under Connections', onclick: () => openDetails(s) }, 'Details'),
        el('button', { class: 'btn btn-ghost btn-sm', type: 'button', title: 'Route / protection settings', onclick: () => { SH.open = `srv:${s.id}`; renderProtection(); } }, 'Route')
      )
    );
  }

  // ---- one-click Velocity network for an owner ----
  async function netInspect(owner) {
    const r = await wgRun(`Looking at ${owner.username}’s servers`, 'GET', `/api/shield/owners/${owner.id}/network`);
    if (r && r.ok) {
      SH.nets[owner.id] = { servers: r.result.servers, proxyId: r.result.proxyId, backendIds: r.result.backendIds, plan: null };
      SH.open = `net:${owner.id}`;
      renderProtection();
    }
  }
  async function netRun(owner, apply) {
    const n = SH.nets[owner.id];
    if (apply && !confirm(`Set up ${owner.username}'s Velocity network?\n\nChanged files are backed up as .dn-backup and the changed servers restart (backends first, then the proxy).`)) return;
    const r = await wgRun(`${apply ? 'Setting up' : 'Previewing'} ${owner.username}’s network`, 'POST', `/api/shield/owners/${owner.id}/network`, { proxyId: n.proxyId, backendIds: n.backendIds, apply });
    if (r && r.ok) {
      n.plan = r.result;
      if (apply) {
        delete SH.nets[owner.id];
        SH.open = null;
        await loadProtection();
        return;
      }
      renderProtection();
    }
  }
  function netPanel(owner) {
    const n = SH.nets[owner.id];
    if (!n) return null;
    const velocities = n.servers.filter((x) => x.software === 'velocity');
    const papers = n.servers.filter((x) => /^paper/.test(x.software));
    const SW = { paper: 'Paper', 'paper-legacy': 'Paper (old)', velocity: 'Velocity', spigot: 'Spigot/vanilla', other: 'not Minecraft', unknown: 'unknown', unreadable: 'unreadable' };
    const plan = n.plan;
    return el(
      'div',
      { class: 'inline-form' },
      el('h3', {}, `Velocity network for ${owner.username}`),
      el('p', { class: 'muted small' }, 'Sets up modern forwarding between the Velocity proxy and its Paper backends (forwarding mode, the shared secret, online-mode), makes the proxy expect what the gateway sends, and remembers each server’s role for later checks.'),
      !velocities.length
        ? el('div', { class: 'note sh-warn' }, `No Velocity server among ${owner.username}’s servers (${n.servers.map((x) => `${x.name}: ${SW[x.software] || x.software}`).join(', ')}).`)
        : el(
            'div',
            { class: 'row row-2' },
            wgField(
              'Proxy (Velocity)',
              el('select', { onchange: (e) => { n.proxyId = Number(e.target.value); n.plan = null; renderProtection(); } }, velocities.map((x) => el('option', { value: String(x.id), selected: n.proxyId === x.id }, `${x.name} · ${x.ports.join(', ')}`)))
            ),
            el(
              'div',
              { class: 'field' },
              el('span', {}, 'Backends (Paper)'),
              papers.length
                ? papers.map((x) =>
                    el(
                      'label',
                      { class: 'fin-check' },
                      el('input', {
                        type: 'checkbox',
                        checked: n.backendIds.includes(x.id),
                        onchange: (e) => {
                          n.backendIds = e.target.checked ? [...n.backendIds, x.id] : n.backendIds.filter((id) => id !== x.id);
                          n.plan = null;
                        },
                      }),
                      ` ${x.name} · ${x.ports.join(', ')}`
                    )
                  )
                : el('small', { class: 'hint' }, 'No Paper servers for this owner.')
            )
          ),
      plan
        ? el(
            'div',
            { class: 'sh-plan' },
            el('table', { class: 'nodes compact' }, el('tbody', {},
              el('tr', {}, el('td', {}, el('b', {}, plan.proxy.name), el('div', { class: 'muted small' }, 'proxy')), el('td', {}, plan.proxy.changes.length ? plan.proxy.changes.map((c) => el('div', {}, c)) : el('span', { class: 'muted' }, 'already set up'))),
              plan.backends.map((b) =>
                el('tr', {}, el('td', {}, el('b', {}, b.name), el('div', { class: 'muted small' }, 'backend')), el('td', {},
                  b.changes.length ? b.changes.map((c) => el('div', {}, c)) : el('span', { class: 'muted' }, 'already set up'),
                  b.skipped.map((c) => el('div', { class: 'sh-badtext small' }, c)),
                  b.missingInProxy ? el('div', { class: 'small', style: 'color:#fcd34d' }, 'Not listed in velocity.toml [servers]: add it there so players can reach it.') : null
                ))
              )
            )),
            plan.problems.length ? el('ul', { class: 'sh-problems' }, plan.problems.map((x) => el('li', {}, x))) : null
          )
        : null,
      el(
        'div',
        { class: 'form-actions' },
        velocities.length ? el('button', { class: `btn ${plan ? 'btn-ghost' : 'btn-primary'}`, type: 'button', onclick: () => netRun(owner, false) }, plan ? 'Preview again' : 'Preview changes') : null,
        plan && velocities.length ? el('button', { class: 'btn btn-primary', type: 'button', onclick: () => netRun(owner, true) }, 'Apply & restart') : null,
        el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { delete SH.nets[owner.id]; SH.open = null; renderProtection(); } }, 'Close')
      )
    );
  }

  function shServers() {
    const d = SH.data;
    const search = el('input', { type: 'search', placeholder: 'Search name, port or owner…', value: SH.q, 'aria-label': 'Search servers' });
    search.addEventListener('input', () => {
      SH.q = search.value;
      const pos = search.selectionStart;
      renderProtection();
      const again = $('#shield input[type=search]');
      if (again) {
        again.focus();
        again.setSelectionRange(pos, pos);
      }
    });
    const nodeSel = el('select', { 'aria-label': 'Node', onchange: (e) => { SH.nodeFilter = e.target.value; renderProtection(); } }, el('option', { value: '' }, 'All nodes'), d.nodes.map((n) => el('option', { value: String(n.id), selected: SH.nodeFilter === String(n.id) }, n.name)));
    const stSel = el(
      'select',
      { 'aria-label': 'Status', onchange: (e) => { SH.statusFilter = e.target.value; renderProtection(); } },
      [['', 'Any status'], ['protected', 'Protected'], ['partial', 'Partly protected'], ['off', 'Not protected'], ['attention', 'Needs attention']].map(([v, l]) => el('option', { value: v, selected: SH.statusFilter === v }, l))
    );
    const groupBox = el('label', { class: 'fin-check' }, el('input', { type: 'checkbox', checked: SH.byOwner, onchange: (e) => { SH.byOwner = e.target.checked; renderProtection(); } }), ' Group by owner');
    const list = shFilteredServers();
    const rows = [];
    const pushServer = (s) => {
      rows.push(serverRow(s));
      if (SH.open === `srv:${s.id}`) {
        if (!SH.forms[SH.open]) SH.forms[SH.open] = serverForm(s);
        rows.push(el('tr', { class: 'sh-formrow' }, el('td', { colspan: '6' }, SH.forms[SH.open])));
      } else if (SH.open === `det:${s.id}`) {
        rows.push(el('tr', { class: 'sh-formrow' }, el('td', { colspan: '6' }, detailsPanel(s))));
      }
    };
    if (SH.byOwner) {
      const owners = (d.owners || []).slice().sort((a, b) => a.username.localeCompare(b.username));
      for (const o of owners) {
        const mine = list.filter((s) => s.user === o.id);
        if (!mine.length) continue;
        rows.push(
          el(
            'tr',
            { class: 'sh-owner' },
            el(
              'td',
              { colspan: '6' },
              el(
                'div',
                { class: 'sh-owner-head' },
                el('span', { class: 'sh-avatar', 'aria-hidden': 'true' }, o.username.slice(0, 1).toUpperCase()),
                el('div', {}, el('b', {}, o.username), o.admin ? el('span', { class: 'chip', style: 'margin-left:8px' }, 'admin') : null, el('div', { class: 'muted small' }, [o.name, o.email].filter(Boolean).join(' · ') || ' ')),
                el('span', { class: 'muted small' }, `${mine.length} server${mine.length === 1 ? '' : 's'}`),
                el('span', { class: 'sh-spacer' }),
                mine.length > 1
                  ? el('button', { class: 'btn btn-outline btn-sm', type: 'button', disabled: !d.settings.clientKey, title: d.settings.clientKey ? 'Velocity + Paper modern forwarding in one click' : 'Add a Client API key under Connections', onclick: () => netInspect(o) }, 'Set up network')
                  : null
              )
            )
          )
        );
        if (SH.open === `net:${o.id}`) rows.push(el('tr', { class: 'sh-formrow' }, el('td', { colspan: '6' }, netPanel(o))));
        mine.forEach(pushServer);
      }
    } else list.forEach(pushServer);
    return [
      el(
        'div',
        { class: 'card glass' },
        el(
          'div',
          { class: 'sh-bar' },
          search,
          nodeSel,
          stSel,
          groupBox,
          el('span', { class: 'sh-spacer' }),
          SH.bulk ? el('span', { class: 'muted small' }, el('span', { class: 'dot live', style: 'margin-right:8px' }), SH.bulk) : null,
          el('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: Boolean(SH.bulk) || !d.settings.clientKey, onclick: () => shBulk('check') }, 'Check all'),
          el('button', { class: 'btn btn-outline btn-sm', type: 'button', disabled: Boolean(SH.bulk) || !d.settings.clientKey, title: 'Only servers whose setup you saved in Details', onclick: () => shBulk('fix') }, 'Fix all (saved setups)')
        ),
        list.length
          ? el(
              'table',
              { class: 'nodes' },
              el('thead', {}, el('tr', {}, el('th', {}, 'Server'), el('th', {}, 'Ports'), el('th', {}, 'Protection'), el('th', {}, 'Real IP (what the gateway sends)'), el('th', {}, 'Config'), el('th', {}))),
              el('tbody', {}, rows)
            )
          : el('p', { class: 'muted', style: 'margin-top:16px' }, 'No servers match.'),
        el('p', { class: 'muted small', style: 'margin-top:12px' }, '* set for this server, different from its node.')
      ),
    ];
  }

  function aliasForm() {
    const d = SH.data;
    const st = d.settings;
    const f = el(
      'form',
      { class: 'card glass sh-open', novalidate: true },
      el('div', { class: 'card-title' }, 'Addresses shown to customers'),
      el('p', { class: 'muted small' }, 'Pterodactyl shows each allocation’s IP alias as the server address. With this on, a port that a gateway protects is shown as that gateway’s name, and a port that isn’t protected is shown as its node’s normal address. It switches by itself whenever you protect, move or unprotect something.'),
      !st.panelSsh ? el('div', { class: 'note sh-warn' }, 'Needs the panel server: on the ', el('a', { href: '#/credentials' }, 'Credentials page'), ', pick which saved server runs the Pterodactyl panel. Pterodactyl’s API can’t change IP aliases, so the panel sets them on that machine.') : null,
      shToggle('auto', st.autoAlias !== false, 'Switch IP aliases automatically', 'Protected → the gateway’s name. Not protected → the node’s address.'),
      el('div', { class: 'card-title', style: 'margin-top:14px;font-size:13px' }, 'Protected: shown as the gateway’s name'),
      el(
        'div',
        { class: 'row row-2' },
        d.gateways.map((g) =>
          wgField(
            `${g.name} (${g.ip})`,
            wgInput(`gw:${g.id}`, { value: g.shownAs || '', placeholder: 'aegis.dreamnodes.cloud' }),
            !g.shownAs
              ? 'Empty = the gateway’s IP. A name is nicer: point it at the gateway IP in DNS (grey cloud).'
              : g.shownOk
                ? `✓ ${g.shownAs} points to ${g.ip}`
                : g.shownResolves
                  ? `✗ ${g.shownAs} points to ${g.shownResolves.join(', ')}, not ${g.ip}: fix its DNS A record`
                  : `✗ ${g.shownAs} doesn’t resolve: add a DNS A record → ${g.ip} (grey cloud)`
          )
        )
      ),
      el('div', { class: 'card-title', style: 'margin-top:6px;font-size:13px' }, 'Not protected: shown as the node’s address'),
      el(
        'div',
        { class: 'row row-2' },
        d.nodes.map((n) => wgField(n.name, wgInput(`node:${n.id}`, { value: n.unprotectedAlias || n.unprotectedGuess || '', placeholder: n.fqdn || 'adv1.dreamnodes.cloud' }), n.unprotectedAlias ? null : n.unprotectedGuess ? 'Filled in from what this node’s servers show now. Save to use it.' : 'Empty = leave unprotected servers as they are.'))
      ),
      el(
        'div',
        { class: 'form-actions' },
        el('button', { class: 'btn btn-primary', type: 'submit' }, 'Save & switch now'),
        st.panelSsh ? el('button', { class: 'btn btn-ghost', type: 'button', onclick: () => shRun('Syncing IP aliases', 'POST', '/api/shield/aliases/sync') }, 'Sync now') : null,
        d.aliasDrift ? el('span', { class: 'small', style: 'color:#fcd34d' }, `${d.aliasDrift} allocation(s) show the wrong address`) : d.aliasDrift === 0 ? el('span', { class: 'muted small' }, '✓ every allocation shows the right address') : null
      )
    );
    f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const v = wgFormValues(f);
      const body = { auto: v.auto, gateways: {}, nodes: {} };
      for (const [k, val] of Object.entries(v)) {
        if (k.startsWith('gw:')) body.gateways[k.slice(3)] = val;
        if (k.startsWith('node:')) body.nodes[k.slice(5)] = val;
      }
      const r = await wgRun('Saving the addresses shown to customers', 'PUT', '/api/shield/aliases', body);
      if (r && r.ok) {
        SH.forms = {};
        await loadProtection(true);
      } else if (r && r.fields) markErrors(f, r.fields);
    });
    return f;
  }

  function shConnections() {
    const st = SH.data.settings;
    const out = [
      el(
        'div',
        { class: 'card glass' },
        el('div', { class: 'card-title' }, 'Logins and keys'),
        el(
          'div',
          { class: 'sh-facts' },
          el('div', {}, el('span', {}, 'Pterodactyl API'), el('b', {}, st.appKey ? `${st.pteroUrl} · app ${st.appKey}${st.clientKey ? ` · client ${st.clientKey}` : ' · no client key'}` : 'not connected')),
          el('div', {}, el('span', {}, 'Panel server (IP aliases)'), el('b', {}, st.panelSsh ? st.panelSsh.host || 'set' : 'not set'))
        ),
        el('div', { class: 'form-actions' }, el('a', { class: 'btn btn-primary', href: '#/credentials' }, 'Open Credentials'))
      ),
    ];
    if (SH.data.connected) {
      if (!SH.forms.alias) SH.forms.alias = aliasForm();
      out.push(SH.forms.alias);
    } else {
      out.unshift(
        el(
          'div',
          { class: 'card glass' },
          el('div', { class: 'card-title' }, 'How Protection works'),
          el('p', { class: 'muted small' }, 'Start by connecting Pterodactyl on the ', el('a', { href: '#/credentials' }, 'Credentials page'), '.'),
          el(
            'ol',
            { class: 'sh-howto' },
            el('li', {}, el('b', {}, 'Connect Pterodactyl'), ' below, so the panel knows your nodes and servers.'),
            el('li', {}, el('b', {}, 'Protect a node'), ' in one click: its whole port range goes through a DreamGate gateway, with the firewall locked to the gateway if you want.'),
            el('li', {}, el('b', {}, 'Tune single servers'), ': real IP on or off, Bedrock real IP, or protection for just one server. “Check config” reads the server’s files and fixes them to match.'),
            el('li', {}, el('b', {}, 'Move'), ' a node or server to another gateway any time: the new route comes up before the old one goes.')
          )
        )
      );
    }
    out.push(
      el(
        'div',
        { class: 'card glass' },
        el('div', { class: 'card-title' }, 'Gateways'),
        SH.data.gateways.length
          ? el('div', { class: 'chips' }, SH.data.gateways.map((g) => el('span', { class: 'chip main' }, `${g.name} · ${g.ip}`)))
          : el('p', { class: 'muted' }, 'None yet.'),
        el('p', { class: 'muted small', style: 'margin-top:10px' }, 'Gateways are the DDoS-protected VPSes running DreamGate. Add or update them on the ', el('a', { href: '#/gateway' }, 'DreamGate page'), '.')
      )
    );
    return out;
  }

  $('#sh-refresh') &&
    $('#sh-refresh').addEventListener('click', () => {
      SH.forms = {};
      SH.checks = {};
      loadProtection(true);
    });
  $('#sh-verify') &&
    $('#sh-verify').addEventListener('click', async () => {
      const r = await wgRun('Checking every gateway against the saved protection', 'POST', '/api/shield/verify');
      if (r && r.ok) await loadProtection();
    });

  // Setup guide (owner only: the HTML comes from /api/guide, which needs the login)
  // ---------------------------------------------------------------------------
  // Rebuilt every time it opens: it shows the real nodes and gateways as they are now.
  let guideSpy = null;
  async function showGuide() {
    $('#view-guide').hidden = false;
    let data;
    try {
      data = await api('GET', '/api/guide');
    } catch {
      return;
    }
    const body = $('#g-body');
    body.innerHTML = data.html; // trusted: our own server-side content
    body.querySelectorAll('section').forEach((s) => s.classList.add('card', 'glass', 'g-sec'));
    const toc = $('#g-toc');
    const links = [...body.querySelectorAll('section')].map((s, i) => {
      const h = s.querySelector('h2');
      const n = String(i + 1).padStart(2, '0');
      h.insertAdjacentHTML('afterbegin', `<span class="g-n">${n}</span>`);
      return el('a', { href: `#${s.id}`, onclick: (e) => { e.preventDefault(); s.scrollIntoView({ behavior: 'smooth', block: 'start' }); } }, el('i', {}, n), el('span', {}, h.textContent.replace(/^\d+/, '').trim()));
    });
    toc.replaceChildren(el('b', {}, 'On this page'), ...links);
    // copy buttons on code blocks
    body.querySelectorAll('.g-code').forEach((c) => {
      const btn = el('button', { class: 'btn btn-ghost btn-sm g-copy', type: 'button', onclick: () => copy(c.querySelector('code').textContent) }, 'Copy');
      c.querySelector('.g-file').append(btn);
    });
    // highlight the section in view
    const secs = [...body.querySelectorAll('section')];
    if (guideSpy) removeEventListener('scroll', guideSpy);
    guideSpy = () => {
      if ($('#view-guide').hidden) return;
      let cur = 0;
      secs.forEach((s, i) => { if (s.getBoundingClientRect().top < innerHeight * 0.35) cur = i; });
      links.forEach((a, i) => a.classList.toggle('on', i === cur));
    };
    addEventListener('scroll', guideSpy, { passive: true });
    guideSpy();
  }

  $('#add-gateway-btn').addEventListener('click', async () => {
    if (!wgHubs.length) {
      try {
        wgHubs = await api('GET', '/api/wg/hubs');
      } catch {
        /* the form still works with a root password */
      }
    }
    delete dgForms.add;
    dgOpen = 'add';
    renderGateways();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  boot();
})();
