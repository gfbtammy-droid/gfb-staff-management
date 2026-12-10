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
  check (role in ('Admin','HOD','Viewer','Finance','Staff','Pending'));
-- Staff logins are linked to one staff record (for claims). Finance sees claims only.
alter table public.app_users add column if not exists staff_code text;

create or replace function public.app_role() returns text
language sql stable security definer set search_path = public as $$
  select coalesce((select case when active then role else 'Pending' end
                   from app_users where uid = auth.uid()), 'Pending')
$$;

create or replace function public.app_depts() returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce((select depts from app_users where uid = auth.uid() and active), '{}')
$$;

create or replace function public.app_staff() returns text
language sql stable security definer set search_path = public as $$
  select (select staff_code from app_users where uid = auth.uid() and active)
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
drop index if exists public.docs_claim_no_uq;
create unique index docs_claim_no_uq on public.docs ((data->>'no')) where coll = 'claim';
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
    -- HOD / Viewer: own departments, never staff claims
    or (public.app_role() in ('HOD','Viewer') and coll not in ('claim','bank')
        and (coll in ('config','dept') or dept = any(public.app_depts())))
    -- Finance: claims and the claim settings only (no appraisals, show cause, vaccine or training)
    or (public.app_role() = 'Finance' and (coll in ('claim','dept','bank') or (coll = 'config' and id = 'claims')))
    -- HOD / Viewer linked to a staff record: their own claims too
    or (public.app_role() in ('HOD','Viewer') and coll = 'claim' and data->>'staffCode' = public.app_staff())
    -- Staff: own claims and the claim settings only
    or (public.app_role() = 'Staff' and ((coll = 'claim' and data->>'staffCode' = public.app_staff())
                                         or (coll = 'config' and id = 'claims')))
  );

drop policy if exists tomb_read on public.tombstones;
create policy tomb_read on public.tombstones for select to authenticated
  using (public.app_role() in ('Admin','HOD','Viewer')
         or (public.app_role() = 'Finance' and coll in ('claim','config','dept','bank'))
         or (public.app_role() = 'Staff' and coll in ('claim','config')));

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
-- ---------------------------------------------------------------- staff claims
-- One record per receipt (coll 'claim'). Flow: Draft -> Submitted -> Checked (Finance) -> Approved (Admin)
-- -> Paid (Finance / Admin). Finance / Admin may Return (to staff, for correction) or Reject.
-- Called only from save_doc. The server decides who may do what, stamps who/when, keeps the history
-- ('log') and the claim number (CLM-YYMM-NNN). Staff can never change workflow or payment fields.
create or replace function public.claim_save(p_id text, p_data jsonb, p_base timestamptz)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_role text := app_role();
  v_side text := case when app_role() in ('Staff','HOD','Viewer') then 'Staff' else app_role() end;  -- HOD / Viewer claim as staff
  v_me   text := app_staff();
  v_who  text := (select coalesce(display_name, email) from app_users where uid = auth.uid());
  v_old docs%rowtype; v_found boolean; v_s docs%rowtype; v_row docs%rowtype;
  v_d jsonb := coalesce(p_data, '{}'); v_code text; v_os text; v_ns text; v_cat jsonb; v_amt numeric;
  v_now text := to_char(now() at time zone 'Asia/Kuala_Lumpur', 'YYYY-MM-DD"T"HH24:MI');
  c_wf constant text[] := array['checkedBy','checkedAt','approvedBy','approvedAt','paidDate','payRef','payMethod','paidBy',
                                'financeNote','returnReason','accCode','accName','submittedAt','log','no'];
  c_pay constant text[] := array['status','paidDate','payRef','payMethod','financeNote'];
begin
  if v_role not in ('Admin','Finance','Staff','HOD','Viewer') then
    raise exception 'Tiada kebenaran / You are not allowed to change claims';
  end if;
  select * into v_old from docs where coll = 'claim' and id = p_id for update;
  v_found := found;
  if v_found and p_base is not null and date_trunc('milliseconds', v_old.updated_at) <> date_trunc('milliseconds', p_base) then
    raise exception 'CONFLICT: Rekod ini telah diubah oleh orang lain. Muat semula dan cuba lagi / Someone else changed this record. Reload and try again';
  end if;
  v_os := case when v_found then coalesce(v_old.data->>'status','Draft') end;
  v_ns := coalesce(nullif(v_d->>'status',''), 'Draft');
  if v_ns not in ('Draft','Submitted','Checked','Approved','Paid','Returned','Rejected') then
    raise exception 'Status tidak sah / Unknown status %', v_ns;
  end if;

  -- whose claim
  if v_side = 'Staff' then
    if v_me is null then
      raise exception 'Akaun anda belum dipautkan kepada rekod staf. Hubungi HR / Your login is not linked to a staff record. Please ask HR';
    end if;
    if v_found and v_old.data->>'staffCode' is distinct from v_me then
      raise exception 'Ini bukan tuntutan anda / This is not your claim';
    end if;
    v_code := v_me;
  elsif v_found and v_role <> 'Admin' then
    v_code := v_old.data->>'staffCode';
  else
    v_code := coalesce(nullif(v_d->>'staffCode',''), v_old.data->>'staffCode');
  end if;
  select * into v_s from docs where coll = 'staff' and id = coalesce(v_code,'');
  if not found then raise exception 'Staf tidak dijumpai / Staff record not found'; end if;

  -- who may do what
  if v_side = 'Staff' then
    if coalesce(v_s.data->>'claims','false') <> 'true' or coalesce(v_s.data->>'active','true') = 'false' then
      raise exception 'Anda tidak layak membuat tuntutan. Hubungi HR / You are not entitled to claims. Please ask HR';
    end if;
    if v_found and v_os not in ('Draft','Submitted','Returned') then
      raise exception 'Tuntutan ini sedang diproses dan tidak boleh diubah / This claim is being processed and can no longer be changed';
    end if;
    if v_ns not in ('Draft','Submitted') then
      raise exception 'Hanya Kewangan / HR boleh mengubah status / Only Finance or HR can change the status';
    end if;
    -- staff never set workflow fields: keep the stored ones
    v_d := v_d - c_wf;
    if v_found then
      v_d := v_d || coalesce((select jsonb_object_agg(k, v) from jsonb_each(v_old.data) x(k, v) where k = any(c_wf)), '{}');
    end if;
  elsif v_role = 'Finance' then
    if not v_found then
      raise exception 'Tuntutan dihantar oleh staf sendiri / Claims are submitted by the staff themselves';
    end if;
    if v_ns = 'Approved' and v_os <> 'Approved' then
      raise exception 'Hanya Admin boleh meluluskan / Only Admin can approve claims';
    end if;
    if v_ns = 'Draft' then raise exception 'Status tidak sah / Finance cannot set a claim back to draft'; end if;
    if v_ns = 'Paid' and v_os not in ('Approved','Paid') then
      raise exception 'Hanya tuntutan yang diluluskan boleh dibayar / Only approved claims can be marked paid';
    end if;
    if v_ns = 'Checked' and v_os not in ('Submitted','Checked') then
      raise exception 'Status tidak sah / Only submitted claims can be marked checked';
    end if;
    if v_os in ('Approved','Paid','Rejected') then
      if v_os = 'Paid' and v_ns <> 'Paid' or v_os = 'Rejected' and v_ns <> 'Rejected' or v_os = 'Approved' and v_ns not in ('Approved','Paid','Returned','Rejected') then
        raise exception 'Hanya Admin boleh membuka semula / Only Admin can reopen this claim';
      end if;
      if v_os = 'Approved' and v_ns in ('Returned','Rejected') then
        -- Finance may still return or reject an approved claim (before payment), with a reason
        v_d := (v_old.data - c_pay - 'returnReason') || jsonb_build_object('status', v_ns, 'returnReason', v_d->'returnReason');
      else
        -- after approval Finance only records the payment
        v_d := (v_old.data - c_pay) || coalesce((select jsonb_object_agg(k, v) from jsonb_each(v_d) x(k, v) where k = any(c_pay)), '{}');
      end if;
    end if;
  end if;
  v_d := v_d - 'log';
  if v_found then v_d := v_d || jsonb_build_object('log', coalesce(v_old.data->'log','[]'::jsonb)); end if;

  -- claim type, amount, receipt
  select c into v_cat from docs d, jsonb_array_elements(coalesce(d.data->'cats','[]')) c
   where d.coll = 'config' and d.id = 'claims' and c->>'name' = v_d->>'category' limit 1;
  begin v_amt := nullif(v_d->>'amount','')::numeric; exception when others then raise exception 'Amaun tidak sah / Amount is not a number'; end;
  -- mileage: km x the rate set by Admin (Settings > Claim types); never typed by the staff
  if coalesce((v_cat->>'mileage')::boolean, false) and nullif(v_d->>'km','') is not null then
    declare v_rate numeric := (select nullif(data->>'mileageRate','')::numeric from docs where coll = 'config' and id = 'claims');
            v_km numeric;
    begin
      begin v_km := (v_d->>'km')::numeric; exception when others then raise exception 'Jarak km tidak sah / Distance (km) is not a number'; end;
      if v_rate is not null then
        v_amt := round(v_km * v_rate, 2);
        v_d := v_d || jsonb_build_object('amount', v_amt, 'rate', v_rate);
      end if;
    end;
  end if;
  if v_ns <> 'Draft' and v_ns <> 'Rejected' then
    if v_cat is null then raise exception 'Pilih jenis tuntutan / Choose the claim type'; end if;
    if coalesce(v_amt,0) <= 0 then raise exception 'Masukkan amaun / Enter the amount (RM)'; end if;
    if coalesce(v_d->>'expenseDate','') !~ '^\d{4}-\d{2}-\d{2}$' then raise exception 'Masukkan tarikh perbelanjaan / Enter the expense date'; end if;
    if (v_d->>'expenseDate')::date > (now() at time zone 'Asia/Kuala_Lumpur')::date then
      raise exception 'Tarikh perbelanjaan tidak boleh pada masa depan / The expense date cannot be in the future';
    end if;
    if coalesce(v_d->>'receipt','') = '' and coalesce((v_cat->>'noReceipt')::boolean, false) = false then
      raise exception 'Lampirkan gambar resit / Attach a photo of the receipt';
    end if;
  end if;
  if v_side = 'Staff' and v_cat is not null and jsonb_array_length(coalesce(v_s.data->'claimCats','[]')) > 0
     and not (v_s.data->'claimCats' ? (v_cat->>'name')) then
    raise exception 'Anda tidak layak untuk jenis tuntutan ini / You are not entitled to this claim type: %', v_cat->>'name';
  end if;
  if coalesce(v_d->>'receipt','') <> '' and v_d->>'receipt' not like 'claims/' || v_code || '/%' then
    raise exception 'Fail resit tidak sah / Receipt file does not belong to this staff';
  end if;
  if v_side = 'Staff' or coalesce(v_d->>'accCode','') = '' then
    v_d := v_d || jsonb_build_object('accCode', v_cat->>'acc', 'accName', v_cat->>'accName');
  end if;
  if v_ns = 'Paid' and coalesce(v_d->>'paidDate','') !~ '^\d{4}-\d{2}-\d{2}$' then
    raise exception 'Masukkan tarikh bayaran / Enter the payment date';
  end if;
  if v_ns in ('Returned','Rejected') and v_ns is distinct from v_os and coalesce(trim(v_d->>'returnReason'),'') = '' then
    raise exception 'Nyatakan sebab / Give the reason so the staff knows what to do';
  end if;

  -- server stamps and history
  v_d := v_d || jsonb_build_object('staffCode', v_code, 'staffName', v_s.data->>'name', 'position', v_s.data->>'position', 'status', v_ns);
  if v_ns is distinct from v_os then
    if v_ns = 'Submitted' then v_d := (v_d - 'returnReason') || jsonb_build_object('submittedAt', v_now); end if;
    if v_ns = 'Checked'  then v_d := v_d || jsonb_build_object('checkedBy', v_who, 'checkedAt', v_now); end if;
    if v_ns = 'Approved' then v_d := v_d || jsonb_build_object('approvedBy', v_who, 'approvedAt', v_now); end if;
    if v_ns = 'Paid'     then v_d := v_d || jsonb_build_object('paidBy', v_who); end if;
    if not (v_ns = 'Draft' and v_os is null) then
      v_d := v_d || jsonb_build_object('log', coalesce(v_d->'log','[]'::jsonb) || jsonb_build_array(jsonb_strip_nulls(jsonb_build_object(
               's', v_ns, 'at', v_now, 'by', v_who,
               'note', case when v_ns in ('Returned','Rejected') then v_d->>'returnReason'
                            when v_ns = 'Paid' then concat_ws(' ', v_d->>'payMethod', v_d->>'payRef') end))));
    end if;
  end if;
  if v_found then
    v_d := v_d || jsonb_build_object('no', v_old.data->>'no');
  else
    v_d := v_d || jsonb_build_object('no', (
      select 'CLM-' || ym || '-' || lpad((coalesce(max(substring(d.data->>'no' from '-([0-9]+)$')::int), 0) + 1)::text, 3, '0')
      from (select to_char(now() at time zone 'Asia/Kuala_Lumpur','YYMM') as ym) y
      left join docs d on d.coll = 'claim' and d.data->>'no' like 'CLM-' || y.ym || '-%'
      group by ym));
  end if;
  v_d := v_d || jsonb_build_object('updatedBy', v_who);

  if v_found then
    update docs set dept = v_s.dept, data = v_d, seq = nextval('docs_seq'), updated_at = clock_timestamp(), updated_by = auth.uid()
     where coll = 'claim' and id = p_id returning * into v_row;
  else
    insert into docs(coll, id, dept, data, updated_at, updated_by)
    values ('claim', p_id, v_s.dept, v_d, clock_timestamp(), auth.uid()) returning * into v_row;
    delete from tombstones where coll = 'claim' and id = p_id;
  end if;
  return jsonb_build_object('coll',v_row.coll,'id',v_row.id,'dept',v_row.dept,'data',v_row.data,'seq',v_row.seq,'updated_at',v_row.updated_at);
exception
  when unique_violation then
    raise exception 'Nombor tuntutan bertembung, tekan Simpan sekali lagi / Claim number clash, press Save again';
end $$;

-- ---------------------------------------------------------------- staff bank details (for paying claims)
-- One record per staff (coll 'bank', id = staff code). Only HR (Admin) and Finance can read or change it;
-- staff and HODs never see it. Every change is in the audit trail.
create or replace function public.bank_save(p_id text, p_data jsonb, p_base timestamptz)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_old docs%rowtype; v_found boolean; v_s docs%rowtype; v_row docs%rowtype; v_no text; v_d jsonb;
begin
  if app_role() not in ('Admin','Finance') then
    raise exception 'Hanya HR / Kewangan / Only HR or Finance can change bank details';
  end if;
  select * into v_s from docs where coll = 'staff' and id = coalesce(p_id,'');
  if not found then raise exception 'Staf tidak dijumpai / Staff record not found'; end if;
  select * into v_old from docs where coll = 'bank' and id = p_id for update;
  v_found := found;
  if v_found and p_base is not null and date_trunc('milliseconds', v_old.updated_at) <> date_trunc('milliseconds', p_base) then
    raise exception 'CONFLICT: Rekod ini telah diubah oleh orang lain. Muat semula dan cuba lagi / Someone else changed this record. Reload and try again';
  end if;
  v_no := regexp_replace(coalesce(p_data->>'accountNo',''), '[\s-]', '', 'g');
  if coalesce(trim(p_data->>'bankName'),'') = '' then raise exception 'Masukkan nama bank / Enter the bank name'; end if;
  if v_no !~ '^\d{6,20}$' then raise exception 'No. akaun mesti 6 hingga 20 digit / Account number must be 6 to 20 digits'; end if;
  if coalesce(trim(p_data->>'holder'),'') = '' then raise exception 'Masukkan nama pemegang akaun / Enter the account holder name'; end if;
  v_d := jsonb_build_object('staffCode', p_id, 'staffName', v_s.data->>'name', 'bankName', upper(trim(p_data->>'bankName')),
           'accountNo', v_no, 'holder', upper(trim(p_data->>'holder')), 'note', coalesce(p_data->>'note',''),
           'updatedBy', (select coalesce(display_name,email) from app_users where uid = auth.uid()));
  if v_found then
    update docs set dept = v_s.dept, data = v_d, seq = nextval('docs_seq'), updated_at = clock_timestamp(), updated_by = auth.uid()
     where coll = 'bank' and id = p_id returning * into v_row;
  else
    insert into docs(coll, id, dept, data, updated_at, updated_by)
    values ('bank', p_id, v_s.dept, v_d, clock_timestamp(), auth.uid()) returning * into v_row;
    delete from tombstones where coll = 'bank' and id = p_id;
  end if;
  return jsonb_build_object('coll',v_row.coll,'id',v_row.id,'dept',v_row.dept,'data',v_row.data,'seq',v_row.seq,'updated_at',v_row.updated_at);
end $$;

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
  if p_coll = 'claim' then return public.claim_save(p_id, p_data, p_base); end if;
  if p_coll = 'bank' then return public.bank_save(p_id, p_data, p_base); end if;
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
  if p_coll = 'claim' and app_role() in ('Staff','HOD','Viewer') then
    -- staff may withdraw their own claim until Finance starts checking it
    if not exists (select 1 from docs where coll = 'claim' and id = p_id and data->>'staffCode' = app_staff()
                   and coalesce(data->>'status','Draft') in ('Draft','Submitted','Returned')) then
      raise exception 'Tuntutan ini tidak boleh dipadam lagi / This claim is already being processed and cannot be deleted';
    end if;
  elsif app_role() <> 'Admin' then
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
    if r->>'coll' not in ('staff','appraisal','scorecard','capa','dept','config','health','training','claim','bank') then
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
drop function if exists public.set_user(uuid,text,text[],text,boolean);
create or replace function public.set_user(p_uid uuid, p_role text, p_depts text[], p_name text, p_active boolean, p_staff text default null)
returns void language plpgsql security definer set search_path = public as $$
begin
  if app_role() <> 'Admin' then raise exception 'Hanya Admin / Admin only'; end if;
  if p_role not in ('Admin','HOD','Viewer','Finance','Staff','Pending') then raise exception 'Peranan tidak sah / Unknown role %', p_role; end if;
  if p_role = 'Staff' and not exists (select 1 from docs where coll = 'staff' and id = coalesce(p_staff,'')) then
    raise exception 'Pilih rekod staf untuk akaun Staf / Choose the staff record this Staff login belongs to';
  end if;
  if exists (select 1 from unnest(coalesce(p_depts,'{}')) x where not exists (select 1 from docs d where d.coll = 'dept' and d.id = x)) then
    raise exception 'Jabatan tidak sah / Unknown department in %', p_depts;
  end if;
  if p_uid = auth.uid() and (p_role <> 'Admin' or not p_active) then
    raise exception 'Anda tidak boleh membuang akses Admin anda sendiri / You cannot remove your own Admin access';
  end if;
  update app_users set role = p_role, depts = case when p_role in ('HOD','Viewer') then coalesce(p_depts,'{}') else '{}' end,
         display_name = nullif(trim(p_name),''), active = p_active, staff_code = nullif(trim(coalesce(p_staff,'')),'')
   where uid = p_uid;
  insert into audit_log(uid, email, coll, doc_id, action, after)
  values (auth.uid(), (select email from app_users where uid = auth.uid()), 'user', p_uid::text, 'set_user',
          jsonb_build_object('role',p_role,'depts',p_depts,'name',p_name,'active',p_active,'staff',p_staff));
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
  public.import_docs(jsonb,boolean), public.set_user(uuid,text,text[],text,boolean,text),
  public.log_access(text,text), public.get_changes(bigint) from public, anon;
grant execute on function public.save_doc(text,text,text,jsonb,timestamptz), public.delete_doc(text,text),
  public.import_docs(jsonb,boolean), public.set_user(uuid,text,text[],text,boolean,text),
  public.log_access(text,text), public.get_changes(bigint), public.app_role(), public.app_depts(), public.app_staff() to authenticated;
revoke execute on function public.claim_save(text,jsonb,timestamptz), public.bank_save(text,jsonb,timestamptz) from public, anon, authenticated;

-- trigger functions are never called directly
revoke execute on function public.on_auth_user_created(), public.docs_audit() from public, anon, authenticated;
revoke execute on function public.app_role(), public.app_depts(), public.app_staff() from public, anon;
grant execute on function public.app_role(), public.app_depts(), public.app_staff() to authenticated;

-- ---------------------------------------------------------------- default claim types (from the Reimbursement Claim Form master)
-- Admin can change them in the app (Settings > Claim types). Rates are never hard coded: the mileage rate is set there.
insert into public.docs(coll, id, data) values ('config', 'claims', jsonb_build_object(
  'mileageRate', null,
  'cats', jsonb_build_array(
    -- SAP B1 account codes (Finance list 09/12/2026); blank = code still to be confirmed
    jsonb_build_object('name','Parking & Toll','acc','909011','accName','PARKING AND TOLL','hint','TNG, parking'),
    jsonb_build_object('name','Petrol Claim','acc','910003','accName','PETROL'),
    jsonb_build_object('name','Mileage Claim','acc','909019','accName','TRAVELLING','hint','From / to and km','mileage',true,'noReceipt',true),
    jsonb_build_object('name','Travelling Expenses','acc','909019','accName','TRAVELLING','hint','Grab, flight, hotel'),
    jsonb_build_object('name','Entertainment - Existing Customer','acc','910001','accName','ENTERTAINMENT'),
    jsonb_build_object('name','Entertainment - Potential Customer','acc','910001','accName','ENTERTAINMENT'),
    jsonb_build_object('name','Health Cert','acc','901001','accName','ADMINISTRATION FEES'),
    jsonb_build_object('name','Studio Tools & Consumables','acc','902004','accName','STUDIO TOOLS & CONSUMABLES','hint','Ice cube, milk etc'),
    jsonb_build_object('name','Staff Refreshment','acc','909016','accName','STAFF REFRESHMENT','hint','Meals'),
    jsonb_build_object('name','Upkeep of Motor Vehicles','acc','930002','accName','UPKEEP OF MOTOR VEHICLES','hint','Company car e.g. Exora AME5151'),
    jsonb_build_object('name','Event & Promotion Expenses','acc','902005','accName','EVENT & PROMOTION EXPENSES'),
    jsonb_build_object('name','Exhibition Expenses','acc','902005','accName','EVENT & PROMOTION EXPENSES'),
    jsonb_build_object('name','Upkeep - Computer Software License','acc','930006','accName','UPKEEP & MAINTENANCE - SOFTWARE LICENSE','hint','Software subscriptions: Claude, ChatGPT, Canva, Microsoft, Adobe'),
    jsonb_build_object('name','Computer & Software','acc','','accName','COMPUTER AND SOFTWARE','hint','Laptop, tablet, computer hardware'),
    jsonb_build_object('name','Office Expenses','acc','901011','accName','OFFICE EXPENSES','hint','Cables, cases, small office items'),
    jsonb_build_object('name','Printing & Stationery','acc','901010','accName','PRINTING AND STATIONERY','hint','Paper, printer ink / cartridge, files'),
    jsonb_build_object('name','Advertisement','acc','','accName','ADVERTISEMENT','hint','Google, TikTok, Shopee, Lazada ads'),
    jsonb_build_object('name','Postage & Courier','acc','910004','accName','POSTAGES AND COURIER','hint','Courier, postage, delivery charges'),
    jsonb_build_object('name','Tools & Consumables','acc','603000','accName','TOOLS AND CONSUMABLES','hint','Production or QC lab tools and consumables'),
    jsonb_build_object('name','Staff Welfare','acc','909017','accName','STAFF WELLFARE','hint','Staff events, lucky draw items'),
    jsonb_build_object('name','Upkeep of Factory','acc','605009','accName','UPKEEP OF FACTORY','hint','Factory repairs and upkeep'),
    jsonb_build_object('name','Gift & Donations','acc','907000','accName','DONATION AND GIFTS'),
    jsonb_build_object('name','HR Expenses','acc','','accName','HR EXPENSES','hint','Recruitment, HR costs'),
    jsonb_build_object('name','Medical Fees','acc','909010','accName','MEDICAL EXPENSES','hint','First aid, staff medical'),
    jsonb_build_object('name','Office Equipment & Furniture','acc','','accName','OFFICE EQUIPMENT / FURNITURE & FITTINGS','hint','Fixed asset: Finance to confirm'),
    jsonb_build_object('name','Upkeep of Machinery','acc','605010','accName','UPKEEP OF MACHINERY','hint','Machine repairs and parts')
  )))
on conflict (coll, id) do nothing;
