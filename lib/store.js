'use strict';
// Job storage. On Vercel: Supabase (private `control` schema, reached only through
// secret-checked cp_* functions). Locally without Supabase settings: JSON files in DATA_DIR.

const fs = require('fs');
const path = require('path');

// ---------------------------------------------------------------------------
class SupabaseStore {
  constructor({ url, key, secret }) {
    this.url = url.replace(/\/+$/, '');
    this.key = key;
    this.secret = secret;
    this.kind = 'supabase';
  }

  async rpc(fn, args) {
    const res = await fetch(`${this.url}/rest/v1/rpc/${fn}`, {
      method: 'POST',
      headers: {
        apikey: this.key,
        Authorization: `Bearer ${this.key}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ p_secret: this.secret, ...args }),
      signal: AbortSignal.timeout(15000),
    });
    const text = await res.text();
    if (!res.ok) {
      let msg = text;
      try {
        msg = JSON.parse(text).message || text;
      } catch {
        /* not json */
      }
      throw new Error(`Database error (${fn}): ${msg}`);
    }
    return text ? JSON.parse(text) : null;
  }

  create(job) {
    return this.rpc('cp_job_insert', { p_job: job });
  }
  get(id) {
    return this.rpc('cp_job_get', { p_id: id });
  }
  list() {
    return this.rpc('cp_job_list', {});
  }
  save(id, patch, logs = []) {
    return this.rpc('cp_job_save', { p_id: id, p_patch: patch, p_logs: logs });
  }
  remove(id) {
    return this.rpc('cp_job_delete', { p_id: id });
  }
  logs(id, after, limit = 1000) {
    return this.rpc('cp_logs_get', { p_id: id, p_after: after, p_limit: limit });
  }
  // Small record store (WireGuard hubs/nodes)
  kvGet(col, id) {
    return this.rpc('cp_kv_get', { p_col: col, p_id: id });
  }
  kvPut(col, id, data) {
    return this.rpc('cp_kv_put', { p_col: col, p_id: id, p_data: data });
  }
  kvList(col) {
    return this.rpc('cp_kv_list', { p_col: col });
  }
  kvDelete(col, id) {
    return this.rpc('cp_kv_delete', { p_col: col, p_id: id });
  }
}

// ---------------------------------------------------------------------------
class FileStore {
  constructor(dir) {
    this.dir = dir;
    this.kind = 'file';
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  jobPath(id) {
    if (!/^[A-Za-z0-9-]+$/.test(id)) throw new Error('bad id');
    return path.join(this.dir, `${id}.json`);
  }
  logPath(id) {
    return path.join(this.dir, `${id}.logs.jsonl`);
  }
  async create(job) {
    const now = new Date().toISOString();
    const full = {
      created_at: now,
      finished_at: null,
      current_step: null,
      error: null,
      log_offset: 0,
      log_partial: '',
      log_seq: 0,
      last_report_at: null,
      results: {},
      warnings: [],
      ...job,
    };
    fs.writeFileSync(this.jobPath(job.id), JSON.stringify(full), { mode: 0o600 });
  }
  async get(id) {
    try {
      return JSON.parse(fs.readFileSync(this.jobPath(id), 'utf8'));
    } catch {
      return null;
    }
  }
  async list() {
    const jobs = [];
    for (const f of fs.readdirSync(this.dir)) {
      if (!f.endsWith('.json')) continue;
      try {
        const j = JSON.parse(fs.readFileSync(path.join(this.dir, f), 'utf8'));
        jobs.push({
          id: j.id,
          created_at: j.created_at,
          finished_at: j.finished_at,
          status: j.status,
          host: j.host,
          panel_domain: j.settings && j.settings.panelFqdn,
          panel_url: j.results && j.results.panel_url,
          current_step: j.current_step,
          error: j.error,
          last_report_at: j.last_report_at,
        });
      } catch {
        /* skip */
      }
    }
    return jobs.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  }
  async save(id, patch, logs = []) {
    const job = await this.get(id);
    if (!job) return;
    Object.assign(job, patch);
    fs.writeFileSync(this.jobPath(id), JSON.stringify(job), { mode: 0o600 });
    if (logs.length) fs.appendFileSync(this.logPath(id), logs.map((l) => JSON.stringify(l)).join('\n') + '\n', { mode: 0o600 });
  }
  async remove(id) {
    const job = await this.get(id);
    if (!job || job.status === 'running') return;
    fs.rmSync(this.jobPath(id), { force: true });
    fs.rmSync(this.logPath(id), { force: true });
  }
  async logs(id, after, limit = 1000) {
    let lines = [];
    try {
      lines = fs.readFileSync(this.logPath(id), 'utf8').split('\n').filter(Boolean);
    } catch {
      return [];
    }
    return lines
      .map((l) => JSON.parse(l))
      .filter((l) => l.seq > after)
      .sort((a, b) => a.seq - b.seq)
      .slice(0, limit);
  }
  kvDir(col) {
    if (!/^[a-z_]+$/.test(col)) throw new Error('bad collection');
    const d = path.join(this.dir, '..', 'kv', col);
    fs.mkdirSync(d, { recursive: true, mode: 0o700 });
    return d;
  }
  async kvGet(col, id) {
    try {
      return JSON.parse(fs.readFileSync(path.join(this.kvDir(col), `${id.replace(/[^A-Za-z0-9-]/g, '')}.json`), 'utf8'));
    } catch {
      return null;
    }
  }
  async kvPut(col, id, data) {
    fs.writeFileSync(path.join(this.kvDir(col), `${id.replace(/[^A-Za-z0-9-]/g, '')}.json`), JSON.stringify(data), { mode: 0o600 });
  }
  async kvList(col) {
    const d = this.kvDir(col);
    return fs
      .readdirSync(d)
      .filter((f) => f.endsWith('.json'))
      .sort()
      .map((f) => JSON.parse(fs.readFileSync(path.join(d, f), 'utf8')));
  }
  async kvDelete(col, id) {
    fs.rmSync(path.join(this.kvDir(col), `${id.replace(/[^A-Za-z0-9-]/g, '')}.json`), { force: true });
  }
}

function createStore() {
  const { SUPABASE_URL, SUPABASE_ANON_KEY, CP_DB_SECRET } = process.env;
  if (SUPABASE_URL && SUPABASE_ANON_KEY && CP_DB_SECRET) {
    return new SupabaseStore({ url: SUPABASE_URL, key: SUPABASE_ANON_KEY, secret: CP_DB_SECRET });
  }
  if (process.env.VERCEL) {
    throw new Error('SUPABASE_URL, SUPABASE_ANON_KEY and CP_DB_SECRET must be set on Vercel.');
  }
  const dir = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'), 'jobs');
  return new FileStore(dir);
}

module.exports = { createStore };
