-- GFB Staff Performance (KPI) app - database setup
-- Safe to run more than once (idempotent).
-- Run in Supabase: SQL Editor > New query > paste > Run.

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------- users
create table if not exists public.app_users (
  uid          uuid primary key references auth.users(id) on delete cascade,
  email        text,
  display_name text,
  role         text not null default 'Pending',
  depts        text[] not null default '{}',
  active       boolean not null default true,
  created_at   timestamptz not null default now()
);
alter table public.app_users drop constraint if exists app_users_role_chk;
alter table public.app_users add constraint app_users_role_chk
  check (role in ('Admin','HOD','Viewer','Pending'));

create or replace function public.app_role() returns text
language sql stable security definer set search_path = public as $$
  select coalesce((select case when active then role else 'Pending' end
                   from app_users where uid = auth.uid()), 'Pending')
$$;

create or replace function public.app_depts() returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce((select depts from app_users where uid = auth.uid() and active), '{}')
$$;

-- new sign-in account -> app_users row. Only tammyng@gfbfood.com becomes Admin automatically; everyone else starts as Pending
create or replace function public.on_auth_user_created() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into app_users(uid, email, display_name, role)
  values (new.id, new.email,
          case when lower(new.email) = 'tammyng@gfbfood.com' then 'Tammy Ng' else split_part(coalesce(new.email,''),'@',1) end,
          case when lower(new.email) = 'tammyng@gfbfood.com' then 'Admin' else 'Pending' end)
  on conflict (uid) do nothing;
  return new;
end $$;
drop trigger if exists trg_auth_user_created on auth.users;
create trigger trg_auth_user_created after insert on auth.users
  for each row execute function public.on_auth_user_created();

-- ---------------------------------------------------------------- records
create sequence if not exists public.docs_seq;
create sequence if not exists public.capa_seq;

create table if not exists public.docs (
  coll       text not null,
  id         text not null,
  dept       text,
  data       jsonb not null default '{}',
  seq        bigint not null default nextval('public.docs_seq'),
  updated_at timestamptz not null default now(),
  updated_by uuid,
  primary key (coll, id)
);
create index if not exists docs_seq_ix on public.docs(seq);
drop index if exists docs_appraisal_uq;
create unique index docs_appraisal_uq on public.docs ((data->>'staff'), (data->>'year')) where coll = 'appraisal';
drop index if exists docs_scorecard_uq;
create unique index docs_scorecard_uq on public.docs (dept, (data->>'month')) where coll = 'scorecard';
drop index if exists docs_capa_no_uq;
create unique index docs_capa_no_uq on public.docs ((data->>'no')) where coll = 'capa';

create table if not exists public.tombstones (
  coll       text not null,
  id         text not null,
  seq        bigint not null default nextval('public.docs_seq'),
  deleted_at timestamptz not null default now(),
  deleted_by uuid,
  primary key (coll, id)
);

create table if not exists public.audit_log (
  id      bigserial primary key,
  at      timestamptz not null default now(),
  uid     uuid,
  email   text,
  coll    text,
  doc_id  text,
  action  text,
  before  jsonb,
  after   jsonb
);
create index if not exists audit_log_at_ix on public.audit_log(at desc);

create table if not exists public.access_log (
  id     bigserial primary key,
  at     timestamptz not null default now(),
  uid    uuid,
  email  text,
  event  text,
  device text
);

-- ---------------------------------------------------------------- row level security
alter table public.app_users  enable row level security;
alter table public.docs       enable row level security;
alter table public.tombstones enable row level security;
alter table public.audit_log  enable row level security;
alter table public.access_log enable row level security;

drop policy if exists app_users_read on public.app_users;
create policy app_users_read on public.app_users for select to authenticated
  using (uid = (select auth.uid()) or (select public.app_role()) = 'Admin');

drop policy if exists docs_read on public.docs;
create policy docs_read on public.docs for select to authenticated
  using (
    public.app_role() = 'Admin'
    or (public.app_role() in ('HOD','Viewer')
        and (coll in ('config','dept') or dept = any(public.app_depts())))
  );

drop policy if exists tomb_read on public.tombstones;
create policy tomb_read on public.tombstones for select to authenticated
  using (public.app_role() <> 'Pending');

drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log for select to authenticated
  using (public.app_role() = 'Admin');

drop policy if exists access_read on public.access_log;
create policy access_read on public.access_log for select to authenticated
  using (public.app_role() = 'Admin');

-- no direct insert/update/delete policies: every write goes through the functions below
revoke insert, update, delete on public.docs, public.tombstones, public.audit_log, public.access_log, public.app_users from anon, authenticated;
grant select on public.docs, public.tombstones, public.audit_log, public.access_log, public.app_users to authenticated;
grant usage on sequence public.docs_seq to authenticated;

-- ---------------------------------------------------------------- audit trigger
create or replace function public.docs_audit() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if current_setting('app.skip_audit', true) = 'on' or coalesce(new.coll, old.coll) = 'trainingview' then return null; end if;
  insert into audit_log(uid, email, coll, doc_id, action, before, after)
  values (auth.uid(), (select email from app_users where uid = auth.uid()),
          coalesce(new.coll, old.coll), coalesce(new.id, old.id), lower(tg_op),
          case when tg_op <> 'INSERT' then old.data end,
          case when tg_op <> 'DELETE' then new.data end);
  return null;
end $$;
drop trigger if exists trg_docs_audit on public.docs;
create trigger trg_docs_audit after insert or update or delete on public.docs
  for each row execute function public.docs_audit();

-- ---------------------------------------------------------------- training: per-department copies for HODs
-- HR keeps one record per training session (coll 'training', HR only). For each department that had staff
-- attending, the database keeps a copy (coll 'trainingview', id '<session>:<dept>') holding only that
-- department's attendees, so a HOD sees just the trainings and people of his/her own department.
create or replace function public.training_views() returns trigger
language plpgsql security definer set search_path = public as $$
declare v_id text := coalesce(new.id, old.id); v_keep text[] := '{}'; d text;
begin
  if coalesce(new.coll, old.coll) <> 'training' then return null; end if;
  if tg_op <> 'DELETE' then
    for d in select distinct a->>'dept' from jsonb_array_elements(coalesce(new.data->'attendees','[]')) a where coalesce(a->>'dept','') <> '' loop
      v_keep := v_keep || d;
      insert into docs(coll, id, dept, data, updated_at, updated_by)
      values ('trainingview', v_id || ':' || d, d,
              (new.data - 'files' - 'source') || jsonb_build_object('session', v_id, 'attendees',
                 coalesce((select jsonb_agg(a) from jsonb_array_elements(new.data->'attendees') a where a->>'dept' = d), '[]')),
              clock_timestamp(), new.updated_by)
      on conflict (coll, id) do update set dept = excluded.dept, data = excluded.data, seq = nextval('docs_seq'), updated_at = clock_timestamp();
      delete from tombstones where coll = 'trainingview' and id = v_id || ':' || d;
    end loop;
  end if;
  for d in select x.id from docs x where x.coll = 'trainingview' and x.data->>'session' = v_id and not (x.dept = any(v_keep)) loop
    delete from docs where coll = 'trainingview' and id = d;
    insert into tombstones(coll, id) values ('trainingview', d)
    on conflict (coll, id) do update set seq = nextval('docs_seq'), deleted_at = now();
  end loop;
  return null;
end $$;
drop trigger if exists trg_training_views on public.docs;
create trigger trg_training_views after insert or update or delete on public.docs
  for each row execute function public.training_views();

-- ---------------------------------------------------------------- read
create or replace function public.get_changes(p_since bigint default 0)
returns jsonb language plpgsql stable security invoker set search_path = public as $$
declare r jsonb;
begin
  select jsonb_build_object(
    'me', (select to_jsonb(u) from app_users u where u.uid = auth.uid()),
    'docs', coalesce((select jsonb_agg(jsonb_build_object('coll',coll,'id',id,'dept',dept,'data',data,
                                     'seq',seq,'updated_at',updated_at) order by seq)
                      from docs where seq > p_since), '[]'),
    'tomb', coalesce((select jsonb_agg(jsonb_build_object('coll',coll,'id',id,'seq',seq))
                      from tombstones where seq > p_since), '[]'),
    'max_seq', greatest(coalesce((select max(seq) from docs),0), coalesce((select max(seq) from tombstones),0))
  ) into r;
  return r;
end $$;

-- ---------------------------------------------------------------- write
create or replace function public.save_doc(p_coll text, p_id text, p_dept text, p_data jsonb,
                                           p_base timestamptz default null)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_role text := app_role();
  v_depts text[] := app_depts();
  v_old docs%rowtype;
  v_data jsonb := p_data;
  v_row docs%rowtype;
  v_dept text := p_dept;
begin
  if v_role not in ('Admin','HOD') then
    raise exception 'Tiada kebenaran menyimpan / You are not allowed to save records';
  end if;
  if p_coll not in ('staff','appraisal','scorecard','capa','dept','config','health','training') then
    raise exception 'Jenis rekod tidak sah / Unknown record type: %', p_coll;
  end if;
  if p_coll in ('staff','dept','config','health','training') and v_role <> 'Admin' then
    raise exception 'Hanya Admin boleh mengubah tetapan dan senarai staf / Only Admin can change settings and the staff list';
  end if;
  if p_coll in ('appraisal','scorecard','capa','staff','health') and coalesce(v_dept,'') = '' then
    raise exception 'Jabatan diperlukan / Department is required';
  end if;

  select * into v_old from docs where coll = p_coll and id = p_id for update;

  -- show cause for supervisors / HODs (appraised under SUP) is filed under SUP: HR only, never the HOD's own department
  if p_coll = 'capa' and v_role <> 'Admin' then
    raise exception 'Tunjuk sebab direkod oleh HR sahaja / Show cause is recorded by HR only';
  end if;
  if p_coll = 'capa' and (select d.data->>'apprGroup' from docs d where d.coll = 'staff' and d.id = coalesce(v_data->>'staffCode', v_old.data->>'staffCode')) = 'SUP' then
    if v_role <> 'Admin' then
      raise exception 'Tunjuk sebab untuk penyelia / HOD diuruskan oleh HR / Show cause for supervisors and HODs is handled by HR';
    end if;
    v_dept := 'SUP';
  end if;

  if v_role = 'HOD' then
    if not (v_dept = any(v_depts)) then
      raise exception 'Anda hanya boleh menyimpan rekod jabatan anda / You can only save records of your own department';
    end if;
    if found and not (v_old.dept = any(v_depts)) then
      raise exception 'Anda hanya boleh menyimpan rekod jabatan anda / You can only save records of your own department';
    end if;
    if found and v_old.data->>'status' = 'Approved' then
      raise exception 'Rekod ini telah diluluskan. Minta HR buka semula / This record is approved. Ask HR to reopen it';
    end if;
    if v_data->>'status' = 'Approved' then
      raise exception 'Hanya Admin/HR boleh meluluskan / Only Admin (HR) can approve';
    end if;
    if p_coll = 'appraisal' and found and v_old.data->>'status' = 'Submitted' then
      raise exception 'Penilaian ini sedang disemak oleh HR / This appraisal is with HR for review. Ask HR to return it to you';
    end if;
    if p_coll = 'scorecard' and found and v_old.data->>'status' = 'Submitted' then
      raise exception 'Kad skor ini sedang disemak oleh HR / This scorecard is with HR for review. Ask HR to return it to you';
    end if;
  end if;

  if found and p_base is not null and date_trunc('milliseconds', v_old.updated_at) <> date_trunc('milliseconds', p_base) then
    raise exception 'CONFLICT: Rekod ini telah diubah oleh orang lain. Muat semula dan cuba lagi / Someone else changed this record. Reload and try again';
  end if;

  -- show cause (collection 'capa'): HR alone records the company decision
  if v_role = 'HOD' and p_coll = 'capa' then
    if coalesce(v_data->>'decision','') <> coalesce(case when found then v_old.data->>'decision' end,'')
       or coalesce(v_data->'suspend','{}'::jsonb) <> coalesce(case when found then v_old.data->'suspend' end, v_data->'suspend', '{}'::jsonb) and coalesce((v_data->'suspend'->>'on')::boolean,false)
       or coalesce(v_data->'meal','{}'::jsonb) <> coalesce(case when found then v_old.data->'meal' end, v_data->'meal', '{}'::jsonb) and coalesce((v_data->'meal'->>'on')::boolean,false)
       or (v_data->>'status' in ('Decided','Filed') and coalesce(case when found then v_old.data->>'status' end,'') not in ('Decided','Filed')) then
      raise exception 'Keputusan hanya oleh HR / Only HR can record the company decision';
    end if;
  end if;

  -- server-side running number for show cause: GFB/HR/EMP/YY/NNN (restarts each year)
  if p_coll = 'capa' and coalesce(v_data->>'no','') = '' then
    v_data := v_data || jsonb_build_object('no', (
      select 'GFB/HR/EMP/' || yy || '/' || lpad((coalesce(max(substring(d.data->>'no' from '/([0-9]+)$')::int), 0) + 1)::text, 3, '0')
      from (select to_char(now() at time zone 'Asia/Kuala_Lumpur','YY') as yy) y
      left join docs d on d.coll = 'capa' and d.data->>'no' like 'GFB/HR/EMP/' || y.yy || '/%'
      group by yy));
  end if;
  if p_coll = 'capa' and found then
    v_data := v_data || jsonb_build_object('no', v_old.data->>'no');  -- number never changes
  end if;

  v_data := v_data || jsonb_build_object('updatedBy', (select coalesce(display_name,email) from app_users where uid = auth.uid()));

  if found then
    update docs set dept = v_dept, data = v_data, seq = nextval('docs_seq'), updated_at = clock_timestamp(), updated_by = auth.uid()
     where coll = p_coll and id = p_id returning * into v_row;
  else
    insert into docs(coll, id, dept, data, updated_at, updated_by)
    values (p_coll, p_id, v_dept, v_data, clock_timestamp(), auth.uid()) returning * into v_row;
    delete from tombstones where coll = p_coll and id = p_id;
  end if;
  return jsonb_build_object('coll',v_row.coll,'id',v_row.id,'dept',v_row.dept,'data',v_row.data,'seq',v_row.seq,'updated_at',v_row.updated_at);
exception
  when unique_violation then
    raise exception 'Rekod sama sudah wujud (staf+tahun atau jabatan+bulan) / A record for this staff+year or department+month already exists';
end $$;

create or replace function public.delete_doc(p_coll text, p_id text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if app_role() <> 'Admin' then
    raise exception 'Hanya Admin boleh memadam / Only Admin can delete';
  end if;
  delete from docs where coll = p_coll and id = p_id;
  insert into tombstones(coll, id, deleted_by) values (p_coll, p_id, auth.uid())
  on conflict (coll, id) do update set seq = nextval('docs_seq'), deleted_at = now(), deleted_by = auth.uid();
end $$;

-- bulk import (Admin only). p_rows = [{coll,id,dept,data}, ...]; existing ids are skipped unless p_overwrite
create or replace function public.import_docs(p_rows jsonb, p_overwrite boolean default false)
returns int language plpgsql security definer set search_path = public as $$
declare r jsonb; n int := 0;
begin
  if app_role() <> 'Admin' then raise exception 'Hanya Admin / Admin only'; end if;
  perform set_config('app.skip_audit','on', true);
  for r in select * from jsonb_array_elements(p_rows) loop
    if r->>'coll' not in ('staff','appraisal','scorecard','capa','dept','config','health','training') then
      raise exception 'Unknown record type %', r->>'coll';
    end if;
    if p_overwrite then
      insert into docs(coll,id,dept,data,updated_by) values (r->>'coll', r->>'id', r->>'dept', r->'data', auth.uid())
      on conflict (coll,id) do update set dept = excluded.dept, data = excluded.data, seq = nextval('docs_seq'), updated_at = now();
    else
      insert into docs(coll,id,dept,data,updated_by) values (r->>'coll', r->>'id', r->>'dept', r->'data', auth.uid())
      on conflict do nothing;
    end if;
    n := n + 1;
  end loop;
  insert into audit_log(uid, email, coll, action, after)
  values (auth.uid(), (select email from app_users where uid = auth.uid()), 'import', 'import', jsonb_build_object('rows', n));
  return n;
end $$;

-- ---------------------------------------------------------------- user admin
create or replace function public.set_user(p_uid uuid, p_role text, p_depts text[], p_name text, p_active boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if app_role() <> 'Admin' then raise exception 'Hanya Admin / Admin only'; end if;
  if p_role not in ('Admin','HOD','Viewer','Pending') then raise exception 'Peranan tidak sah / Unknown role %', p_role; end if;
  if exists (select 1 from unnest(coalesce(p_depts,'{}')) x where not exists (select 1 from docs d where d.coll = 'dept' and d.id = x)) then
    raise exception 'Jabatan tidak sah / Unknown department in %', p_depts;
  end if;
  if p_uid = auth.uid() and (p_role <> 'Admin' or not p_active) then
    raise exception 'Anda tidak boleh membuang akses Admin anda sendiri / You cannot remove your own Admin access';
  end if;
  update app_users set role = p_role, depts = coalesce(p_depts,'{}'), display_name = nullif(trim(p_name),''), active = p_active
   where uid = p_uid;
  insert into audit_log(uid, email, coll, doc_id, action, after)
  values (auth.uid(), (select email from app_users where uid = auth.uid()), 'user', p_uid::text, 'set_user',
          jsonb_build_object('role',p_role,'depts',p_depts,'name',p_name,'active',p_active));
end $$;

create or replace function public.log_access(p_event text, p_device text)
returns void language sql security definer set search_path = public as $$
  insert into access_log(uid, email, event, device)
  values (auth.uid(), (select email from app_users where uid = auth.uid()), left(p_event,40), left(p_device,200));
$$;

-- Admin lists (RLS still applies: only Admin rows come back)
create or replace function public.admin_list(p_what text, p_limit int default 300)
returns jsonb language plpgsql stable security invoker set search_path = public as $$
begin
  if p_what = 'users' then
    return coalesce((select jsonb_agg(to_jsonb(u) order by u.email) from app_users u), '[]');
  elsif p_what = 'audit' then
    return coalesce((select jsonb_agg(to_jsonb(a) order by a.at desc) from (select * from audit_log order by at desc limit p_limit) a), '[]');
  elsif p_what = 'access' then
    return coalesce((select jsonb_agg(to_jsonb(a) order by a.at desc) from (select * from access_log order by at desc limit p_limit) a), '[]');
  end if;
  return '[]';
end $$;
revoke execute on function public.admin_list(text,int) from public, anon;
grant execute on function public.admin_list(text,int) to authenticated;

revoke execute on function public.save_doc(text,text,text,jsonb,timestamptz), public.delete_doc(text,text),
  public.import_docs(jsonb,boolean), public.set_user(uuid,text,text[],text,boolean),
  public.log_access(text,text), public.get_changes(bigint) from public, anon;
grant execute on function public.save_doc(text,text,text,jsonb,timestamptz), public.delete_doc(text,text),
  public.import_docs(jsonb,boolean), public.set_user(uuid,text,text[],text,boolean),
  public.log_access(text,text), public.get_changes(bigint), public.app_role(), public.app_depts() to authenticated;

-- trigger functions are never called directly
revoke execute on function public.on_auth_user_created(), public.docs_audit() from public, anon, authenticated;
revoke execute on function public.app_role(), public.app_depts() from public, anon;
grant execute on function public.app_role(), public.app_depts() to authenticated;
