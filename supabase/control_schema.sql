-- DreamNodes Control: install jobs. Private schema (not exposed through the Supabase API);
-- the app reaches it only through the secret-checked cp_* functions below.
-- After applying, store the hash of your CP_DB_SECRET:
--   insert into control.config (k, v) values ('api_secret_sha256', encode(extensions.digest('<CP_DB_SECRET>', 'sha256'), 'hex'));

create schema if not exists control;
revoke all on schema control from public, anon, authenticated;

create table control.config (k text primary key, v text not null);

create table control.jobs (
  id text primary key,
  created_at timestamptz not null default now(),
  finished_at timestamptz,
  status text not null,
  host text,
  ssh_port int,
  username text,
  settings jsonb not null default '{}'::jsonb,
  steps jsonb not null default '{}'::jsonb,
  current_step text,
  results jsonb not null default '{}'::jsonb,
  warnings jsonb not null default '[]'::jsonb,
  error text,
  secrets jsonb not null default '{}'::jsonb,
  report_token_hash text,
  log_offset bigint not null default 0,
  log_partial text not null default '',
  log_seq int not null default 0,
  last_report_at timestamptz
);

create table control.job_logs (
  job_id text not null references control.jobs(id) on delete cascade,
  seq int not null,
  t bigint not null,
  type text not null,
  text text not null,
  primary key (job_id, seq)
);

alter table control.config enable row level security;
alter table control.jobs enable row level security;
alter table control.job_logs enable row level security;

create or replace function control.check_secret(p_secret text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if p_secret is null
     or encode(extensions.digest(p_secret, 'sha256'), 'hex') is distinct from
        (select v from control.config where k = 'api_secret_sha256') then
    raise exception 'unauthorized' using errcode = '42501';
  end if;
end $$;
revoke all on function control.check_secret(text) from public, anon, authenticated;

create or replace function public.cp_job_insert(p_secret text, p_job jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform control.check_secret(p_secret);
  insert into control.jobs (id, status, host, ssh_port, username, settings, steps, results, warnings, secrets, report_token_hash)
  values (
    p_job->>'id', p_job->>'status', p_job->>'host', (p_job->>'ssh_port')::int, p_job->>'username',
    coalesce(p_job->'settings', '{}'::jsonb), coalesce(p_job->'steps', '{}'::jsonb),
    coalesce(p_job->'results', '{}'::jsonb), coalesce(p_job->'warnings', '[]'::jsonb),
    coalesce(p_job->'secrets', '{}'::jsonb), p_job->>'report_token_hash'
  );
end $$;

create or replace function public.cp_job_save(p_secret text, p_id text, p_patch jsonb, p_logs jsonb default '[]'::jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform control.check_secret(p_secret);
  update control.jobs set
    status         = case when p_patch ? 'status' then p_patch->>'status' else status end,
    finished_at    = case when p_patch ? 'finished_at' then (p_patch->>'finished_at')::timestamptz else finished_at end,
    steps          = case when p_patch ? 'steps' then p_patch->'steps' else steps end,
    current_step   = case when p_patch ? 'current_step' then p_patch->>'current_step' else current_step end,
    results        = case when p_patch ? 'results' then p_patch->'results' else results end,
    warnings       = case when p_patch ? 'warnings' then p_patch->'warnings' else warnings end,
    error          = case when p_patch ? 'error' then p_patch->>'error' else error end,
    log_offset     = case when p_patch ? 'log_offset' then (p_patch->>'log_offset')::bigint else log_offset end,
    log_partial    = case when p_patch ? 'log_partial' then p_patch->>'log_partial' else log_partial end,
    log_seq        = case when p_patch ? 'log_seq' then (p_patch->>'log_seq')::int else log_seq end,
    last_report_at = case when p_patch ? 'last_report_at' then (p_patch->>'last_report_at')::timestamptz else last_report_at end
  where id = p_id;
  if jsonb_array_length(coalesce(p_logs, '[]'::jsonb)) > 0 then
    insert into control.job_logs (job_id, seq, t, type, text)
    select p_id, x.seq, x.t, x.type, x.text
    from jsonb_to_recordset(p_logs) as x(seq int, t bigint, type text, text text)
    on conflict do nothing;
  end if;
end $$;

create or replace function public.cp_job_get(p_secret text, p_id text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform control.check_secret(p_secret);
  select to_jsonb(j) into r from control.jobs j where j.id = p_id;
  return r;
end $$;

create or replace function public.cp_job_list(p_secret text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform control.check_secret(p_secret);
  select coalesce(jsonb_agg(x order by x.created_at desc), '[]'::jsonb) into r from (
    select id, created_at, finished_at, status, host, settings->>'panelFqdn' as panel_domain,
           results->>'panel_url' as panel_url, current_step, error, last_report_at
    from control.jobs order by created_at desc limit 200
  ) x;
  return r;
end $$;

create or replace function public.cp_job_delete(p_secret text, p_id text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform control.check_secret(p_secret);
  delete from control.jobs where id = p_id and status <> 'running';
end $$;

create or replace function public.cp_logs_get(p_secret text, p_id text, p_after int, p_limit int default 1000) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform control.check_secret(p_secret);
  select coalesce(jsonb_agg(jsonb_build_object('seq', l.seq, 't', l.t, 'type', l.type, 'text', l.text) order by l.seq), '[]'::jsonb) into r
  from (select * from control.job_logs where job_id = p_id and seq > p_after order by seq limit least(p_limit, 2000)) l;
  return r;
end $$;

-- Small record store for WireGuard hubs and nodes
create table control.kv (
  collection text not null,
  id text not null,
  data jsonb not null,
  updated_at timestamptz not null default now(),
  primary key (collection, id)
);
alter table control.kv enable row level security;

create or replace function public.cp_kv_put(p_secret text, p_col text, p_id text, p_data jsonb) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform control.check_secret(p_secret);
  insert into control.kv (collection, id, data, updated_at) values (p_col, p_id, p_data, now())
  on conflict (collection, id) do update set data = excluded.data, updated_at = now();
end $$;

create or replace function public.cp_kv_get(p_secret text, p_col text, p_id text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform control.check_secret(p_secret);
  select data into r from control.kv where collection = p_col and id = p_id;
  return r;
end $$;

create or replace function public.cp_kv_list(p_secret text, p_col text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare r jsonb;
begin
  perform control.check_secret(p_secret);
  select coalesce(jsonb_agg(data order by id), '[]'::jsonb) into r from control.kv where collection = p_col;
  return r;
end $$;

create or replace function public.cp_kv_delete(p_secret text, p_col text, p_id text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform control.check_secret(p_secret);
  delete from control.kv where collection = p_col and id = p_id;
end $$;
