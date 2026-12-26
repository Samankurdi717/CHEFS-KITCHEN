-- القرية اللبنانية: secure community foundation
create extension if not exists pgcrypto;

create table if not exists public.community_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default 'ئەندام',
  city text,
  bio text,
  is_admin boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.community_groups (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  description text not null default '',
  visibility text not null default 'public' check (visibility in ('public','private')),
  created_at timestamptz not null default now()
);

create table if not exists public.community_members (
  group_id uuid references public.community_groups(id) on delete cascade,
  user_id uuid references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (group_id,user_id)
);

create table if not exists public.community_posts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  group_id uuid references public.community_groups(id) on delete set null,
  body text not null check (char_length(body) between 2 and 5000),
  status text not null default 'published' check (status in ('pending','published','removed')),
  created_at timestamptz not null default now()
);

create table if not exists public.community_messages (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references auth.users(id) on delete cascade,
  recipient_id uuid not null references auth.users(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 3000),
  created_at timestamptz not null default now(),
  constraint no_self_message check (sender_id <> recipient_id)
);

create table if not exists public.community_reports (
  id uuid primary key default gen_random_uuid(),
  reporter_id uuid not null references auth.users(id) on delete cascade,
  post_id uuid references public.community_posts(id) on delete cascade,
  reason text not null check (char_length(reason) between 3 and 1000),
  status text not null default 'open' check (status in ('open','reviewed','dismissed')),
  created_at timestamptz not null default now()
);

create or replace function public.guard_community_admin_flag()
returns trigger language plpgsql as $$
begin
  if new.is_admin is distinct from old.is_admin and auth.uid() is not null then
    raise exception 'Only a database administrator can change admin status';
  end if;
  return new;
end; $$;

drop trigger if exists community_admin_flag_guard on public.community_profiles;
create trigger community_admin_flag_guard before update on public.community_profiles
for each row execute function public.guard_community_admin_flag();

create or replace function public.handle_new_community_user()
returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into public.community_profiles(id,display_name)
  values(new.id, coalesce(nullif(new.raw_user_meta_data->>'display_name',''),'ئەندام'))
  on conflict (id) do nothing;
  return new;
end; $$;

drop trigger if exists on_community_user_created on auth.users;
create trigger on_community_user_created after insert on auth.users
for each row execute function public.handle_new_community_user();

alter table public.community_profiles enable row level security;
alter table public.community_groups enable row level security;
alter table public.community_members enable row level security;
alter table public.community_posts enable row level security;
alter table public.community_messages enable row level security;
alter table public.community_reports enable row level security;

drop policy if exists "profiles readable by signed in" on public.community_profiles;
create policy "profiles readable by signed in" on public.community_profiles for select to authenticated using (true);
drop policy if exists "users update own profile" on public.community_profiles;
create policy "users update own profile" on public.community_profiles for update to authenticated using (auth.uid()=id) with check (auth.uid()=id);

drop policy if exists "groups readable" on public.community_groups;
create policy "groups readable" on public.community_groups for select to authenticated using (visibility='public' or exists(select 1 from public.community_members m where m.group_id=id and m.user_id=auth.uid()) or exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin));
drop policy if exists "admins manage groups" on public.community_groups;
create policy "admins manage groups" on public.community_groups for all to authenticated using (exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin)) with check (exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin));

drop policy if exists "memberships visible to signed in" on public.community_members;
create policy "memberships visible to signed in" on public.community_members for select to authenticated using (true);
drop policy if exists "users join themselves" on public.community_members;
create policy "users join themselves" on public.community_members for insert to authenticated with check (user_id=auth.uid());
drop policy if exists "users leave themselves" on public.community_members;
create policy "users leave themselves" on public.community_members for delete to authenticated using (user_id=auth.uid());

drop policy if exists "published posts readable" on public.community_posts;
create policy "published posts readable" on public.community_posts for select to authenticated using (status='published' or user_id=auth.uid() or exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin));
drop policy if exists "members create posts" on public.community_posts;
create policy "members create posts" on public.community_posts for insert to authenticated with check (user_id=auth.uid() and status='pending');
drop policy if exists "authors edit pending posts" on public.community_posts;
create policy "authors edit pending posts" on public.community_posts for update to authenticated using (user_id=auth.uid() and status='pending') with check (user_id=auth.uid() and status='pending');
drop policy if exists "admins moderate posts" on public.community_posts;
create policy "admins moderate posts" on public.community_posts for all to authenticated using (exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin)) with check (exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin));

drop policy if exists "participants read messages" on public.community_messages;
create policy "participants read messages" on public.community_messages for select to authenticated using (sender_id=auth.uid() or recipient_id=auth.uid());
drop policy if exists "users send messages" on public.community_messages;
create policy "users send messages" on public.community_messages for insert to authenticated with check (sender_id=auth.uid());

drop policy if exists "users create reports" on public.community_reports;
create policy "users create reports" on public.community_reports for insert to authenticated with check (reporter_id=auth.uid());
drop policy if exists "reporters and admins read reports" on public.community_reports;
create policy "reporters and admins read reports" on public.community_reports for select to authenticated using (reporter_id=auth.uid() or exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin));
drop policy if exists "admins update reports" on public.community_reports;
create policy "admins update reports" on public.community_reports for update to authenticated using (exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin)) with check (exists(select 1 from public.community_profiles p where p.id=auth.uid() and p.is_admin));

insert into public.community_groups(name,description) values
('گفتوگۆی گشتی','گفتوگۆ و ناسینی ئەندامان'),
('بازاڕی یاسایی','ڕیکلامی کاڵا و خزمەتگوزاریی یاسایی'),
('کار و پیشە','دەرفەتی کار و شارەزایی'),
('هونەر و ژیان','وێنە، هونەر و بیرۆکە'),
('پرسیار و یارمەتی','پرسیار و وەڵامی بەسوود')
on conflict(name) do nothing;
