'use strict';
// Pterodactyl API client: the Application API (nodes, servers, allocations) with an
// Application key (ptla_…), and the Client API (files, power) with a root admin's
// Client key (ptlc_…), which can open every server on the panel.

class PteroError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status || 0;
  }
}

function normUrl(u) {
  let s = String(u || '').trim().replace(/\/+$/, '');
  if (s && !/^https?:\/\//i.test(s)) s = `https://${s}`;
  return s;
}

function client({ url, appKey, clientKey, timeoutMs = 20000, fetchImpl = fetch }) {
  const base = normUrl(url);

  async function call(kind, method, path, { body, raw, text } = {}) {
    const key = kind === 'app' ? appKey : clientKey;
    if (!key) {
      throw new PteroError(
        kind === 'app'
          ? 'No Pterodactyl Application API key saved (Protection → Connections).'
          : 'No Pterodactyl Client API key saved (Protection → Connections). It is needed to read and fix server config files.'
      );
    }
    const headers = { Authorization: `Bearer ${key}`, Accept: 'Application/vnd.pterodactyl.v1+json' };
    let payload;
    if (raw !== undefined) {
      headers['Content-Type'] = 'text/plain';
      payload = raw;
    } else if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetchImpl(`${base}/api/${kind === 'app' ? 'application' : 'client'}${path}`, {
        method,
        headers,
        body: payload,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (e) {
      const why = e.name === 'TimeoutError' ? 'timed out' : e.cause ? e.cause.code || e.cause.message : e.message;
      throw new PteroError(`Could not reach the Pterodactyl panel at ${base} (${why}).`);
    }
    const ctype = res.headers.get('content-type') || '';
    if (res.status >= 300 && res.status < 400) {
      throw new PteroError(`The panel redirected the API call (${res.status} → ${res.headers.get('location') || '?'}). Check the panel URL (https, no extra path).`, res.status);
    }
    if (res.status === 204) return null;
    const bodyText = await res.text();
    if (/text\/html/i.test(ctype) && res.status !== 200) {
      if (/cloudflare|cf-chl|challenge/i.test(bodyText)) {
        const prefix = `/api/${kind === 'app' ? 'application' : 'client'}/`;
        throw new PteroError(
          `Cloudflare blocked ${prefix}${path.split('?')[0].replace(/^\//, '')} with a challenge page. In Cloudflare → Security → WAF, add a Skip rule for URI Path starting with ${prefix} (Protection needs both /api/application/ and /api/client/), placed above any challenge rule.`,
          res.status
        );
      }
      throw new PteroError(`The panel answered ${res.status} with a web page instead of the API. Check the panel URL.`, res.status);
    }
    if (text && res.ok) return bodyText;
    let data = null;
    try {
      data = bodyText ? JSON.parse(bodyText) : null;
    } catch {
      if (res.ok) throw new PteroError(`The panel sent something that is not JSON for ${path}. Check the panel URL.`, res.status);
    }
    if (!res.ok) {
      const detail = data && data.errors && data.errors[0] ? data.errors[0].detail || data.errors[0].code : '';
      if (res.status === 401) throw new PteroError(`The ${kind === 'app' ? 'Application' : 'Client'} API key was rejected (401). Create a new one and save it again.`, 401);
      if (res.status === 403) {
        throw new PteroError(
          kind === 'app'
            ? 'The Application API key lacks permission (403). Give it Read & Write on Nodes, Allocations and Servers.'
            : 'The Client API key cannot open this server (403). Use a Client key from a root admin account.',
          403
        );
      }
      if (res.status === 404) throw new PteroError(`Not found on the panel: ${path}${detail ? ` (${detail})` : ''}`, 404);
      if (res.status === 429) throw new PteroError('The panel is rate-limiting the API (429). Wait a minute and try again.', 429);
      throw new PteroError(`Panel API error ${res.status}${detail ? `: ${detail}` : ''}`, res.status);
    }
    return data;
  }

  /** Every page of a list endpoint. */
  async function all(path, perPage = 100) {
    const out = [];
    for (let page = 1; page <= 200; page++) {
      const sep = path.includes('?') ? '&' : '?';
      const d = await call('app', 'GET', `${path}${sep}per_page=${perPage}&page=${page}`);
      for (const item of (d && d.data) || []) out.push(item.attributes);
      const p = d && d.meta && d.meta.pagination;
      if (!p || page >= p.total_pages) break;
    }
    return out;
  }

  const enc = encodeURIComponent;

  return {
    base,
    async nodes() {
      return (await all('/nodes')).map((n) => ({
        id: n.id,
        uuid: n.uuid,
        name: n.name,
        fqdn: n.fqdn,
        maintenance: Boolean(n.maintenance_mode),
      }));
    },
    async users() {
      return (await all('/users')).map((u) => ({ id: u.id, username: u.username, email: u.email, firstName: u.first_name, lastName: u.last_name, admin: Boolean(u.root_admin) }));
    },
    async servers() {
      return (await all('/servers?include=allocations', 50)).map(mapServer);
    },
    async server(id) {
      const d = await call('app', 'GET', `/servers/${enc(id)}?include=allocations`);
      return mapServer(d.attributes);
    },
    /** Quick check that both keys work; returns counts. */
    async test() {
      const n = await call('app', 'GET', '/nodes?per_page=1');
      const s = await call('app', 'GET', '/servers?per_page=1');
      const res = {
        nodes: (n && n.meta && n.meta.pagination && n.meta.pagination.total) || 0,
        servers: (s && s.meta && s.meta.pagination && s.meta.pagination.total) || 0,
        clientKey: false,
      };
      if (clientKey) {
        const acct = await call('client', 'GET', '/account');
        res.clientKey = true;
        res.clientAdmin = Boolean(acct && acct.attributes && acct.attributes.admin);
        res.clientUser = acct && acct.attributes ? acct.attributes.username : null;
      }
      return res;
    },
    async listFiles(identifier, dir = '/') {
      const d = await call('client', 'GET', `/servers/${enc(identifier)}/files/list?directory=${enc(dir)}`);
      return ((d && d.data) || []).map((f) => ({ name: f.attributes.name, file: Boolean(f.attributes.is_file) }));
    },
    async readFile(identifier, file) {
      return call('client', 'GET', `/servers/${enc(identifier)}/files/contents?file=${enc(file)}`, { text: true });
    },
    async writeFile(identifier, file, content) {
      await call('client', 'POST', `/servers/${enc(identifier)}/files/write?file=${enc(file)}`, { raw: content });
    },
    async power(identifier, signal) {
      await call('client', 'POST', `/servers/${enc(identifier)}/power`, { body: { signal } });
    },
    async state(identifier) {
      const d = await call('client', 'GET', `/servers/${enc(identifier)}/resources`);
      return d && d.attributes ? d.attributes.current_state : 'unknown';
    },
  };
}

function mapServer(s) {
  return {
    id: s.id,
    uuid: s.uuid,
    identifier: s.identifier,
    name: s.name,
    node: s.node,
    user: s.user,
    suspended: Boolean(s.suspended),
    primaryAllocation: s.allocation,
    allocations: (((s.relationships || {}).allocations || {}).data || []).map((a) => ({
      id: a.attributes.id,
      ip: a.attributes.ip,
      alias: a.attributes.alias || null,
      port: a.attributes.port,
    })),
  };
}

module.exports = { client, normUrl, PteroError };
