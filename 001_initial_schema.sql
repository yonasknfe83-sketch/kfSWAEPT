-- DiCO initial schema. Run in Supabase SQL Editor as the project owner.
create extension if not exists pgcrypto;

create type public.member_status as enum ('pending','approved','rejected','removed');
create type public.task_status as enum ('Not Started','In Progress','Completed');
create type public.task_priority as enum ('Low','Normal','High');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null check (length(trim(full_name)) between 1 and 120),
  email text not null,
  role text not null default 'Project Programmer' check (role in ('Project Administrator','Project Analyst','Project Designer','Project Technologist','Project Programmer')),
  status public.member_status not null default 'pending',
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references public.profiles(id) on delete set null
);
create index profiles_status_idx on public.profiles(status);

create table public.announcements (
  id uuid primary key default gen_random_uuid(), title text not null check(length(trim(title)) between 1 and 160),
  body text not null, category text not null default 'General', author_id uuid not null references public.profiles(id),
  created_at timestamptz not null default now()
);
create table public.meetings (
  id uuid primary key default gen_random_uuid(), title text not null, agenda text not null default '',
  starts_at timestamptz not null, room_name text not null unique, organizer_id uuid not null references public.profiles(id),
  created_at timestamptz not null default now()
);
create table public.documents (
  id uuid primary key default gen_random_uuid(), title text not null, description text not null default '', category text not null default 'General',
  url text not null check(url ~ '^https://'), owner_id uuid not null references public.profiles(id), created_at timestamptz not null default now()
);
create table public.tasks (
  id uuid primary key default gen_random_uuid(), title text not null, description text not null default '',
  due_at date, priority public.task_priority not null default 'Normal', status public.task_status not null default 'Not Started',
  created_by uuid not null references public.profiles(id), created_at timestamptz not null default now()
);
create table public.task_assignments (
  task_id uuid not null references public.tasks(id) on delete cascade,
  member_id uuid not null references public.profiles(id) on delete cascade,
  primary key(task_id, member_id)
);
create table public.organization_settings (
  id integer primary key default 1 check(id=1), organization_name text not null default 'kfSWAIEPT', whatsapp_url text,
  updated_at timestamptz not null default now(), updated_by uuid references public.profiles(id)
);
insert into public.organization_settings(id) values (1) on conflict do nothing;
create table public.activity_logs (
  id bigint generated always as identity primary key, actor_id uuid references public.profiles(id) on delete set null,
  action text not null, target_type text not null, target_id text, created_at timestamptz not null default now()
);

create function public.is_approved_member() returns boolean language sql stable security definer set search_path=public as $$
  select exists(select 1 from public.profiles p where p.id=auth.uid() and p.status='approved');
$$;
create function public.is_admin() returns boolean language sql stable security definer set search_path=public as $$
  select exists(select 1 from public.profiles p where p.id=auth.uid() and p.status='approved' and p.role='Project Administrator');
$$;
revoke all on function public.is_approved_member() from public;
revoke all on function public.is_admin() from public;
grant execute on function public.is_approved_member(), public.is_admin() to authenticated;

-- Signup creates a pending profile; the client cannot choose its approval state or role.
create function public.create_pending_profile() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into public.profiles(id,full_name,email,status,role)
  values(new.id,coalesce(new.raw_user_meta_data->>'full_name','New member'),new.email,'pending','Project Programmer');
  return new;
end; $$;
create trigger auth_user_pending_profile after insert on auth.users for each row execute function public.create_pending_profile();

-- Admin-only member management. Removed accounts lose all internal access immediately.
create function public.admin_set_member(target uuid, new_status public.member_status, new_role text default null)
returns void language plpgsql security definer set search_path=public as $$
begin
  if not public.is_admin() then raise exception 'Administrator permission required'; end if;
  if new_role is not null and new_role not in ('Project Administrator','Project Analyst','Project Designer','Project Technologist','Project Programmer') then raise exception 'Invalid role'; end if;
  update public.profiles set status=new_status, role=coalesce(new_role,role), reviewed_at=now(), reviewed_by=auth.uid() where id=target;
  if not found then raise exception 'Member not found'; end if;
  insert into public.activity_logs(actor_id,action,target_type,target_id) values(auth.uid(),'member_'||new_status::text,'profile',target::text);
end; $$;
revoke all on function public.admin_set_member(uuid,public.member_status,text) from public;
grant execute on function public.admin_set_member(uuid,public.member_status,text) to authenticated;

alter table public.profiles enable row level security;
alter table public.announcements enable row level security;
alter table public.meetings enable row level security;
alter table public.documents enable row level security;
alter table public.tasks enable row level security;
alter table public.task_assignments enable row level security;
alter table public.organization_settings enable row level security;
alter table public.activity_logs enable row level security;

create policy "profiles self or admin read" on public.profiles for select to authenticated using (id=auth.uid() or public.is_admin());
create policy "admins update profiles" on public.profiles for update to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "approved members read announcements" on public.announcements for select to authenticated using(public.is_approved_member());
create policy "admins manage announcements" on public.announcements for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "approved members read meetings" on public.meetings for select to authenticated using(public.is_approved_member());
create policy "admins manage meetings" on public.meetings for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "approved members read documents" on public.documents for select to authenticated using(public.is_approved_member());
create policy "admins manage documents" on public.documents for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "approved members read tasks" on public.tasks for select to authenticated using(public.is_approved_member());
create policy "admins manage tasks" on public.tasks for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "approved members read assignments" on public.task_assignments for select to authenticated using(public.is_approved_member());
create policy "admins manage assignments" on public.task_assignments for all to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "approved members read settings" on public.organization_settings for select to authenticated using(public.is_approved_member());
create policy "admins update settings" on public.organization_settings for update to authenticated using(public.is_admin()) with check(public.is_admin());
create policy "admins read audit" on public.activity_logs for select to authenticated using(public.is_admin());

-- FIRST ADMIN BOOTSTRAP:
-- After creating your account, run this once in the SQL Editor as project owner,
-- replacing the email with your verified signup email. Do not expose service keys.
-- update public.profiles set status='approved', role='Project Administrator', reviewed_at=now()
-- where email='YOUR_EMAIL_HERE';
