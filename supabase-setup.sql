-- ============================================================
-- Resultora — Step 2: real accounts database setup (Supabase)
-- ------------------------------------------------------------
-- Owner: paste this WHOLE file into your Supabase project's
-- SQL Editor (Dashboard -> SQL Editor -> New query) and Run.
-- It is safe to run more than once (idempotent).
--
-- IMPORTANT ORDER:
--   1. Run this file FIRST, before anyone creates an account.
--   2. Then the OWNER creates the first account in the app.
--      The first account becomes owner + approved automatically.
--   3. Only after that, share the team link. Everyone after the
--      owner starts as member + pending and sees nothing until
--      the owner approves them.
--
-- What this creates:
--   profiles       one row per person (name, email, role, status)
--   team_settings  one row: Real sending On/Off, Pause everyone,
--                  business name and address (Real sending OFF)
--   gmail_accounts shell for each member's own Gmails (max 10).
--                  NO passwords and NO tokens are stored here.
--                  Gmail sign-in is a later step.
--   do_not_contact team-wide permanent stop list
--
-- Every rule is enforced in the database with Row Level
-- Security (RLS), not only on the screen:
--   * pending / rejected people can read ONLY their own profile
--   * approved members can read the team list, team settings and
--     the stop list
--   * gmail_accounts: strictly your own rows. Not even the team
--     owner can see another member's Gmails.
--   * only the owner can approve / reject / remove people and
--     change Real sending / Pause everyone
--   * the owner cannot demote or remove themselves, and there
--     can only ever be one owner
--   * maximum 9 people in total, maximum 10 Gmails per member
--   * the stop list is permanent: no update or delete via the API
-- ============================================================

create extension if not exists pgcrypto;

-- ------------------------------------------------------------
-- Tables
-- ------------------------------------------------------------

create table if not exists public.profiles (
  id         uuid primary key references auth.users (id) on delete cascade,
  name       text not null default '',
  email      text not null default '',
  role       text not null default 'member'
             check (role in ('owner', 'member')),
  status     text not null default 'pending'
             check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- There can only ever be one owner.
create unique index if not exists profiles_one_owner_idx
  on public.profiles (role) where role = 'owner';

create table if not exists public.team_settings (
  id               integer primary key default 1 check (id = 1),
  real_sending     boolean not null default false,
  paused           boolean not null default false,
  business_name    text not null default 'Resultora',
  business_address text not null default '',
  updated_by       uuid,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now()
);

-- The single settings row. Real sending starts OFF.
insert into public.team_settings (id) values (1)
on conflict (id) do nothing;

create table if not exists public.gmail_accounts (
  id             uuid primary key default gen_random_uuid(),
  owner_id       uuid not null references public.profiles (id) on delete cascade,
  email          text not null check (position('@' in email) > 1),
  daily_limit    integer not null default 100
                 check (daily_limit >= 1 and daily_limit <= 100),
  warmup_enabled boolean not null default false,
  warmup_day     integer not null default 0
                 check (warmup_day >= 0 and warmup_day <= 21),
  status         text not null default 'not_connected'
                 check (status in ('not_connected', 'connected', 'paused', 'disconnected')),
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now()
);

-- One row per Gmail per member (email compared in lower case).
create unique index if not exists gmail_accounts_owner_email_idx
  on public.gmail_accounts (owner_id, lower(email));

create index if not exists gmail_accounts_owner_idx
  on public.gmail_accounts (owner_id, created_at);

create table if not exists public.do_not_contact (
  id           uuid primary key default gen_random_uuid(),
  business_key text not null default '',
  email        text not null default '',
  domain       text not null default '',
  reason       text not null default '',
  created_by   uuid references public.profiles (id) on delete set null,
  created_at   timestamptz not null default now(),
  check (business_key <> '' or email <> '' or domain <> '')
);

create unique index if not exists do_not_contact_email_idx
  on public.do_not_contact (lower(email)) where email <> '';
create unique index if not exists do_not_contact_domain_idx
  on public.do_not_contact (lower(domain)) where domain <> '';
create unique index if not exists do_not_contact_business_key_idx
  on public.do_not_contact (lower(business_key)) where business_key <> '';

-- ------------------------------------------------------------
-- Helper functions (used by the security rules below)
-- SECURITY DEFINER + empty search_path: they read profiles
-- without triggering the profiles policies again (no recursion).
-- ------------------------------------------------------------

create or replace function public.is_approved_member()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.status = 'approved'
  );
$$;

create or replace function public.is_owner()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.status = 'approved' and p.role = 'owner'
  );
$$;

revoke execute on function public.is_approved_member() from public, anon;
revoke execute on function public.is_owner() from public, anon;
grant execute on function public.is_approved_member() to authenticated;
grant execute on function public.is_owner() to authenticated;

-- ------------------------------------------------------------
-- Triggers: the hard rules
-- ------------------------------------------------------------

create or replace function public.touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

-- Maximum 9 people in total. The lock stops two sign-ups at the
-- same moment from both slipping past the count.
create or replace function public.profiles_enforce_max_nine()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform pg_advisory_xact_lock(hashtext('resultora_max_nine_people'));
  if (select count(*) from public.profiles) >= 9 then
    raise exception 'Resultora team is full: 9 people maximum.';
  end if;
  return new;
end;
$$;

drop trigger if exists profiles_max_nine on public.profiles;
create trigger profiles_max_nine
  before insert on public.profiles
  for each row execute function public.profiles_enforce_max_nine();

-- Nobody can promote themselves. Only the owner can change
-- another person's role/status, the owner cannot demote or
-- un-approve themselves, and nobody can become a second owner.
-- (auth.uid() is null in the SQL Editor / server jobs, which are
-- trusted admin paths and are not blocked here.)
create or replace function public.profiles_guard_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is null then
    return new;
  end if;

  if new.id <> old.id then
    raise exception 'A profile id cannot be changed.';
  end if;

  if new.created_at <> old.created_at then
    raise exception 'A profile creation date cannot be changed.';
  end if;

  if public.is_owner() then
    if old.id = auth.uid()
       and (new.role <> old.role or new.status <> old.status) then
      raise exception 'The owner cannot demote or remove themselves.';
    end if;
    if new.role = 'owner' and old.role <> 'owner' then
      raise exception 'Resultora has only one owner.';
    end if;
  else
    -- A member may only edit their own name (the policy below
    -- already limits them to their own row).
    if new.role <> old.role
       or new.status <> old.status
       or new.email <> old.email then
      raise exception 'Only the owner can change roles or approval status.';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists profiles_guard on public.profiles;
create trigger profiles_guard
  before update on public.profiles
  for each row execute function public.profiles_guard_update();

drop trigger if exists profiles_touch on public.profiles;
create trigger profiles_touch
  before update on public.profiles
  for each row execute function public.touch_updated_at();

-- Maximum 10 Gmails per member.
create or replace function public.gmail_accounts_enforce_max_ten()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform pg_advisory_xact_lock(
    hashtext('resultora_max_ten_gmails_' || new.owner_id::text));
  if (select count(*) from public.gmail_accounts
      where owner_id = new.owner_id) >= 10 then
    raise exception 'Maximum 10 Gmails per member.';
  end if;
  return new;
end;
$$;

drop trigger if exists gmail_accounts_max_ten on public.gmail_accounts;
create trigger gmail_accounts_max_ten
  before insert on public.gmail_accounts
  for each row execute function public.gmail_accounts_enforce_max_ten();

-- A Gmail row can never be handed to another member.
create or replace function public.gmail_accounts_guard_update()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.owner_id <> old.owner_id then
    raise exception 'A Gmail account cannot be moved to another member.';
  end if;
  if new.created_at <> old.created_at then
    raise exception 'A Gmail account creation date cannot be changed.';
  end if;
  -- Only the Google sign-in step (server side) may mark a Gmail
  -- as connected; a member cannot fake it through the API.
  if auth.uid() is not null
     and new.status = 'connected' and old.status <> 'connected' then
    raise exception 'A Gmail becomes connected only through Google sign-in.';
  end if;
  return new;
end;
$$;

drop trigger if exists gmail_accounts_guard on public.gmail_accounts;
create trigger gmail_accounts_guard
  before update on public.gmail_accounts
  for each row execute function public.gmail_accounts_guard_update();

drop trigger if exists gmail_accounts_touch on public.gmail_accounts;
create trigger gmail_accounts_touch
  before update on public.gmail_accounts
  for each row execute function public.touch_updated_at();

-- Remember who last changed the team settings.
create or replace function public.team_settings_stamp()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.created_at = old.created_at;
  new.updated_at = now();
  if auth.uid() is not null then
    new.updated_by = auth.uid();
  end if;
  return new;
end;
$$;

drop trigger if exists team_settings_stamp_trigger on public.team_settings;
create trigger team_settings_stamp_trigger
  before update on public.team_settings
  for each row execute function public.team_settings_stamp();

-- ------------------------------------------------------------
-- New account -> profile row.
-- First account ever = owner + approved. Everyone after that
-- = member + pending, until the owner approves them.
-- ------------------------------------------------------------

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_is_first boolean;
begin
  -- Lock so two first sign-ups at the same moment cannot both
  -- become owner.
  perform pg_advisory_xact_lock(hashtext('resultora_first_owner'));
  v_is_first := not exists (select 1 from public.profiles);

  insert into public.profiles (id, name, email, role, status)
  values (
    new.id,
    coalesce(new.raw_user_meta_data ->> 'name',
             new.raw_user_meta_data ->> 'full_name', ''),
    coalesce(new.email, ''),
    case when v_is_first then 'owner' else 'member' end,
    case when v_is_first then 'approved' else 'pending' end
  )
  on conflict (id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- If accounts were created before this file was run and there
-- are no profiles yet, build profiles for them in sign-up
-- order: the earliest account becomes the owner.
do $$
begin
  if not exists (select 1 from public.profiles) then
    insert into public.profiles (id, name, email, role, status, created_at)
    select
      s.id,
      coalesce(s.raw_user_meta_data ->> 'name',
               s.raw_user_meta_data ->> 'full_name', ''),
      coalesce(s.email, ''),
      case when s.rn = 1 then 'owner' else 'member' end,
      case when s.rn = 1 then 'approved' else 'pending' end,
      s.created_at
    from (
      select u.*, row_number() over (order by u.created_at) as rn
      from auth.users u
    ) s
    where s.rn <= 9
    on conflict (id) do nothing;
  end if;
end;
$$;

-- ------------------------------------------------------------
-- Row Level Security
-- ------------------------------------------------------------

alter table public.profiles       enable row level security;
alter table public.team_settings  enable row level security;
alter table public.gmail_accounts enable row level security;
alter table public.do_not_contact enable row level security;

-- Signed-out visitors get nothing at all.
revoke all on public.profiles       from anon;
revoke all on public.team_settings  from anon;
revoke all on public.gmail_accounts from anon;
revoke all on public.do_not_contact from anon;

grant select, update, delete on public.profiles       to authenticated;
grant select, update         on public.team_settings  to authenticated;
grant select, insert, update, delete on public.gmail_accounts to authenticated;
grant select, insert         on public.do_not_contact to authenticated;

-- profiles ---------------------------------------------------
-- Read: your own row always; the full team list only once you
-- are approved. Pending/rejected people see nobody else.
drop policy if exists "profiles_select" on public.profiles;
create policy "profiles_select" on public.profiles
  for select to authenticated
  using (id = auth.uid() or public.is_approved_member());

-- No insert policy on purpose: profile rows are created only by
-- the sign-up trigger above, never directly through the API.

-- Update: your own row (name only — see guard trigger), or any
-- row if you are the owner (approve / reject).
drop policy if exists "profiles_update" on public.profiles;
create policy "profiles_update" on public.profiles
  for update to authenticated
  using (id = auth.uid() or public.is_owner())
  with check (id = auth.uid() or public.is_owner());

-- Delete: only the owner, never themselves, never the owner row.
-- (Removing a rejected person frees one of the 9 seats.)
drop policy if exists "profiles_delete" on public.profiles;
create policy "profiles_delete" on public.profiles
  for delete to authenticated
  using (public.is_owner() and id <> auth.uid() and role <> 'owner');

-- team_settings ----------------------------------------------
-- Read: approved members only. Change: owner only.
-- No insert/delete: the one row already exists.
drop policy if exists "team_settings_select" on public.team_settings;
create policy "team_settings_select" on public.team_settings
  for select to authenticated
  using (public.is_approved_member());

drop policy if exists "team_settings_update" on public.team_settings;
create policy "team_settings_update" on public.team_settings
  for update to authenticated
  using (public.is_owner())
  with check (public.is_owner() and id = 1);

-- gmail_accounts ---------------------------------------------
-- Strictly your own rows, and only once approved. There is no
-- owner exception here: the team owner cannot see or use
-- another member's Gmails.
drop policy if exists "gmail_accounts_select" on public.gmail_accounts;
create policy "gmail_accounts_select" on public.gmail_accounts
  for select to authenticated
  using (owner_id = auth.uid() and public.is_approved_member());

drop policy if exists "gmail_accounts_insert" on public.gmail_accounts;
create policy "gmail_accounts_insert" on public.gmail_accounts
  for insert to authenticated
  with check (owner_id = auth.uid() and public.is_approved_member());

drop policy if exists "gmail_accounts_update" on public.gmail_accounts;
create policy "gmail_accounts_update" on public.gmail_accounts
  for update to authenticated
  using (owner_id = auth.uid() and public.is_approved_member())
  with check (owner_id = auth.uid() and public.is_approved_member());

drop policy if exists "gmail_accounts_delete" on public.gmail_accounts;
create policy "gmail_accounts_delete" on public.gmail_accounts
  for delete to authenticated
  using (owner_id = auth.uid() and public.is_approved_member());

-- do_not_contact ---------------------------------------------
-- Approved members can read the stop list and add to it.
-- No update or delete policy: a stop is permanent.
drop policy if exists "do_not_contact_select" on public.do_not_contact;
create policy "do_not_contact_select" on public.do_not_contact
  for select to authenticated
  using (public.is_approved_member());

drop policy if exists "do_not_contact_insert" on public.do_not_contact;
create policy "do_not_contact_insert" on public.do_not_contact
  for insert to authenticated
  with check (public.is_approved_member() and created_by = auth.uid());

-- Done. Next: put the Project URL + anon public key into
-- public/config.js, deploy, and create the OWNER account first.
