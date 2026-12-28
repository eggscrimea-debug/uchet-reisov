-- Security migration for uchet-reisov. Run once in Supabase SQL Editor as project owner,
-- AFTER publishing the updated index.html and closing all editing sessions.
-- Does not replace the workspace key, delete rides, or change existing journal data.
-- All changes are transactional. Reload the app on every device after success.
begin;

-- Keep the existing shared workspace and require its current membership check.
do $$
begin
  if to_regclass('public.app_state') is null
     or to_regclass('public.edit_lock') is null
     or to_regprocedure('public.has_workspace_access()') is null then
    raise exception 'Existing shared-workspace schema was not found. No changes applied.';
  end if;
end $$;

-- Private revision history. Neither anonymous nor authenticated API clients can read it.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
create table if not exists private.workspace_state_versions (
  id bigint generated always as identity primary key,
  recorded_at timestamptz not null default clock_timestamp(),
  source_updated_at timestamptz,
  data jsonb not null
);
alter table private.workspace_state_versions enable row level security;
revoke all on private.workspace_state_versions from public, anon, authenticated;
create index if not exists workspace_state_versions_recorded_idx
  on private.workspace_state_versions (recorded_at desc);

-- Save the original snapshot before making any access-control changes.
insert into private.workspace_state_versions(source_updated_at, data)
select updated_at, data from public.app_state
where user_id = '00000000-0000-4000-8000-000000000001'::uuid
and not exists (select 1 from private.workspace_state_versions);

create or replace function private.capture_workspace_state_version()
returns trigger language plpgsql security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if new.user_id <> '00000000-0000-4000-8000-000000000001'::uuid then
    return new;
  end if;
  if tg_op = 'UPDATE' then
    if new.data is not distinct from old.data then return new; end if;
  end if;
  insert into private.workspace_state_versions(source_updated_at,data)
  values (new.updated_at,new.data);
  -- Retain up to 150 versions, normally for 30 days. Always keep the latest version.
  delete from private.workspace_state_versions
  where id <> (select max(id) from private.workspace_state_versions)
    and (recorded_at < clock_timestamp() - interval '30 days'
      or id in (select id from private.workspace_state_versions order by id desc offset 150));
  return new;
end $$;
revoke all on function private.capture_workspace_state_version() from public, anon, authenticated;
drop trigger if exists capture_workspace_state_version on public.app_state;
create trigger capture_workspace_state_version
after insert or update of data on public.app_state
for each row execute function private.capture_workspace_state_version();

-- Tie edit rights to the authenticated device identity AND its editing session.
alter table public.edit_lock add column if not exists lock_owner uuid;
alter table public.edit_lock enable row level security;

create or replace function public.acquire_edit_lock(
  p_session_id text, p_owner_label text, p_lease_seconds integer default 120
)
returns table(acquired boolean, session_id text, owner_label text, expires_at timestamptz)
language plpgsql security definer
set search_path = pg_catalog, pg_temp
as $$
declare
  v_workspace constant uuid := '00000000-0000-4000-8000-000000000001';
  v_uid uuid := auth.uid();
  v_row public.edit_lock%rowtype;
begin
  if v_uid is null or public.has_workspace_access() is not true then
    raise exception 'Valid invitation link required' using errcode = '42501';
  end if;
  if p_session_id is null or length(trim(p_session_id)) not between 12 and 160 then
    raise exception 'Invalid editing session';
  end if;
  insert into public.edit_lock as l(user_id, session_id, owner_label, expires_at, updated_at, lock_owner)
  values (v_workspace, p_session_id, left(coalesce(nullif(trim(p_owner_label),''),'Пользователь'),80),
    now() + make_interval(secs => greatest(60, least(coalesce(p_lease_seconds,120),300))),
    now(), v_uid)
  on conflict (user_id) do update
    set session_id = excluded.session_id, owner_label = excluded.owner_label,
        expires_at = excluded.expires_at, updated_at = excluded.updated_at,
        lock_owner = excluded.lock_owner
    where l.expires_at <= now()
       or (l.session_id = excluded.session_id and l.lock_owner = excluded.lock_owner)
  returning l.* into v_row;
  if found then
    return query select true, v_row.session_id, v_row.owner_label, v_row.expires_at;
  else
    select l.* into v_row from public.edit_lock l where l.user_id = v_workspace;
    return query select false, null::text, v_row.owner_label, v_row.expires_at;
  end if;
end $$;

create or replace function public.renew_edit_lock(
  p_session_id text, p_lease_seconds integer default 120
) returns boolean language plpgsql security definer
set search_path = pg_catalog, pg_temp
as $$
declare v_count integer;
begin
  if auth.uid() is null or public.has_workspace_access() is not true then
    raise exception 'Valid invitation link required' using errcode = '42501';
  end if;
  update public.edit_lock l
    set expires_at = now() + make_interval(secs => greatest(60, least(coalesce(p_lease_seconds,120),300))),
        updated_at = now()
    where l.user_id = '00000000-0000-4000-8000-000000000001'::uuid
      and l.session_id = p_session_id and l.lock_owner = auth.uid() and l.expires_at > now();
  get diagnostics v_count = row_count;
  return v_count = 1;
end $$;

create or replace function public.release_edit_lock(p_session_id text)
returns boolean language plpgsql security definer
set search_path = pg_catalog, pg_temp
as $$
declare v_count integer;
begin
  if auth.uid() is null or public.has_workspace_access() is not true then
    raise exception 'Valid invitation link required' using errcode = '42501';
  end if;
  delete from public.edit_lock l
    where l.user_id = '00000000-0000-4000-8000-000000000001'::uuid
      and l.session_id = p_session_id and l.lock_owner = auth.uid();
  get diagnostics v_count = row_count;
  return v_count = 1;
end $$;

-- Publish status only. Other devices never need the active session identifier.
create or replace function public.workspace_edit_lock_status()
returns table(session_id text, owner_label text, expires_at timestamptz)
language plpgsql security definer
set search_path = pg_catalog, pg_temp
as $$
begin
  if auth.uid() is null or public.has_workspace_access() is not true then
    raise exception 'Valid invitation link required' using errcode = '42501';
  end if;
  return query select null::text, l.owner_label, l.expires_at
  from public.edit_lock l
  where l.user_id = '00000000-0000-4000-8000-000000000001'::uuid
    and l.expires_at > now();
end $$;

-- Only this RPC may change the journal from an application device.
-- Lock the lease row for the duration of the write to prevent races with release/acquire.
create or replace function public.save_workspace_state(p_session_id text,p_data jsonb)
returns boolean language plpgsql security definer
set search_path = pg_catalog, pg_temp
as $$
declare v_workspace constant uuid := '00000000-0000-4000-8000-000000000001';
begin
  if auth.uid() is null or public.has_workspace_access() is not true then
    raise exception 'Valid invitation link required' using errcode = '42501';
  end if;
  if jsonb_typeof(p_data) is distinct from 'object'
    or jsonb_typeof(p_data->'rids') is distinct from 'array'
    or jsonb_typeof(p_data->'senderTariffs') is distinct from 'array'
    or jsonb_typeof(p_data->'barges') is distinct from 'array' then
    raise exception 'Invalid journal snapshot' using errcode = '22023';
  end if;
  perform 1 from public.edit_lock l
  where l.user_id = v_workspace
    and l.session_id = p_session_id and l.lock_owner = auth.uid()
    and l.expires_at > clock_timestamp()
  for update;
  if not found then
    raise exception 'Editing lock lost or not owned by this device' using errcode = '42501';
  end if;
  insert into public.app_state(user_id,data,updated_at)
  values(v_workspace,p_data,clock_timestamp())
  on conflict(user_id) do update set data=excluded.data,updated_at=excluded.updated_at;
  return true;
end $$;

-- Block direct table writes, deletes and lock manipulation even if legacy policies exist.
alter table public.app_state enable row level security;
revoke all on public.app_state from public, anon, authenticated;
grant select on public.app_state to authenticated;
drop policy if exists "app_state_shared_workspace" on public.app_state;
create policy "app_state_shared_workspace" on public.app_state
for select to authenticated
using (user_id = '00000000-0000-4000-8000-000000000001'::uuid
       and public.has_workspace_access());
revoke all on public.edit_lock from public, anon, authenticated;

revoke all on function public.acquire_edit_lock(text,text,integer) from public, anon, authenticated;
revoke all on function public.renew_edit_lock(text,integer) from public, anon, authenticated;
revoke all on function public.release_edit_lock(text) from public, anon, authenticated;
revoke all on function public.workspace_edit_lock_status() from public, anon, authenticated;
revoke all on function public.save_workspace_state(text,jsonb) from public, anon, authenticated;
grant execute on function public.acquire_edit_lock(text,text,integer) to authenticated;
grant execute on function public.renew_edit_lock(text,integer) to authenticated;
grant execute on function public.release_edit_lock(text) to authenticated;
grant execute on function public.workspace_edit_lock_status() to authenticated;
grant execute on function public.save_workspace_state(text,jsonb) to authenticated;

notify pgrst, 'reload schema';
commit;

-- Database owner only: view a list of snapshots without displaying confidential contents.
-- select id, recorded_at, jsonb_array_length(data->'rids') as rides
-- from private.workspace_state_versions order by id desc;
