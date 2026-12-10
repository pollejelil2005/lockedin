-- Locked In: database setup. Run once in Supabase > SQL Editor.

create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  name text not null default 'New member',
  handle text unique,
  bio text not null default '',
  goal int not null default 120,
  created_at timestamptz not null default now()
);

create table if not exists public.posts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  subject text not null default 'Study session',
  minutes int not null check (minutes > 0),
  verified boolean not null default false,
  filmed boolean not null default false,
  caption text not null default '',
  video_path text,
  proof_path text,
  posted boolean not null default true,
  started_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists posts_started_idx on public.posts (started_at desc);

create table if not exists public.follows (
  follower uuid not null references public.profiles(id) on delete cascade,
  following uuid not null references public.profiles(id) on delete cascade,
  primary key (follower, following)
);

create table if not exists public.respects (
  user_id uuid not null references public.profiles(id) on delete cascade,
  post_id uuid not null references public.posts(id) on delete cascade,
  primary key (user_id, post_id)
);

create table if not exists public.groups (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  stakes text not null default '',
  code text unique not null,
  owner uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.group_members (
  group_id uuid not null references public.groups(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  primary key (group_id, user_id)
);

grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on all tables in schema public to authenticated;

alter table public.profiles enable row level security;
alter table public.posts enable row level security;
alter table public.follows enable row level security;
alter table public.respects enable row level security;
alter table public.groups enable row level security;
alter table public.group_members enable row level security;

create policy "profiles readable" on public.profiles for select to authenticated using (true);
create policy "own profile insert" on public.profiles for insert to authenticated with check (auth.uid() = id);
create policy "own profile update" on public.profiles for update to authenticated using (auth.uid() = id);

create policy "posts readable" on public.posts for select to authenticated using (posted or user_id = auth.uid());
create policy "own posts insert" on public.posts for insert to authenticated with check (user_id = auth.uid());
create policy "own posts update" on public.posts for update to authenticated using (user_id = auth.uid());
create policy "own posts delete" on public.posts for delete to authenticated using (user_id = auth.uid());

create policy "follows readable" on public.follows for select to authenticated using (true);
create policy "own follows insert" on public.follows for insert to authenticated with check (follower = auth.uid());
create policy "own follows delete" on public.follows for delete to authenticated using (follower = auth.uid());

create policy "respects readable" on public.respects for select to authenticated using (true);
create policy "own respects insert" on public.respects for insert to authenticated with check (user_id = auth.uid());
create policy "own respects delete" on public.respects for delete to authenticated using (user_id = auth.uid());

create policy "groups readable" on public.groups for select to authenticated using (true);
create policy "own groups insert" on public.groups for insert to authenticated with check (owner = auth.uid());
create policy "owner updates group" on public.groups for update to authenticated using (owner = auth.uid());
create policy "owner deletes group" on public.groups for delete to authenticated using (owner = auth.uid());

create policy "members readable" on public.group_members for select to authenticated using (true);
create policy "join self or owner adds" on public.group_members for insert to authenticated
  with check (user_id = auth.uid() or exists (select 1 from public.groups g where g.id = group_id and g.owner = auth.uid()));
create policy "leave self or owner removes" on public.group_members for delete to authenticated
  using (user_id = auth.uid() or exists (select 1 from public.groups g where g.id = group_id and g.owner = auth.uid()));

-- New sign-ups get a profile automatically.
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare base text;
begin
  base := lower(regexp_replace(split_part(new.email, '@', 1), '[^a-zA-Z0-9_.]', '', 'g'));
  insert into public.profiles (id, name, handle)
  values (new.id,
          coalesce(nullif(new.raw_user_meta_data->>'name', ''), split_part(new.email, '@', 1)),
          base || substr(md5(new.id::text), 1, 4));
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Video + photo storage (public links, each person writes only their own folder).
insert into storage.buckets (id, name, public) values ('videos', 'videos', true)
  on conflict (id) do nothing;
create policy "videos read" on storage.objects for select to authenticated using (bucket_id = 'videos');
create policy "own folder upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'videos' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "own folder delete" on storage.objects for delete to authenticated
  using (bucket_id = 'videos' and (storage.foldername(name))[1] = auth.uid()::text);

-- v2: video thumbnails + allow re-uploads to your own folder.
alter table public.posts add column if not exists thumb_path text;
create policy "own folder update" on storage.objects for update to authenticated
  using (bucket_id = 'videos' and (storage.foldername(name))[1] = auth.uid()::text)
  with check (bucket_id = 'videos' and (storage.foldername(name))[1] = auth.uid()::text);

-- v3: saved sessions can be posted for 24 hours after they're made.
revoke update on public.posts from authenticated;
grant update (posted, caption) on public.posts to authenticated;
drop policy if exists "own posts update" on public.posts;
create policy "own posts update" on public.posts for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and (posted = false or created_at > now() - interval '24 hours'));

-- v4: private accounts, follow requests, deleting videos.
alter table public.profiles add column if not exists private boolean not null default false;
alter table public.follows add column if not exists approved boolean not null default true;

drop policy if exists "own follows insert" on public.follows;
create policy "own follows insert" on public.follows for insert to authenticated
  with check (follower = auth.uid() and (approved = false
    or not exists (select 1 from public.profiles pr where pr.id = following and pr.private)));
drop policy if exists "own follows delete" on public.follows;
create policy "own follows delete" on public.follows for delete to authenticated
  using (follower = auth.uid() or following = auth.uid());
drop policy if exists "approve requests" on public.follows;
create policy "approve requests" on public.follows for update to authenticated
  using (following = auth.uid()) with check (following = auth.uid());
revoke update on public.follows from authenticated;
grant update (approved) on public.follows to authenticated;

drop policy if exists "posts readable" on public.posts;
create policy "posts readable" on public.posts for select to authenticated using (
  posts.user_id = auth.uid() or (posts.posted and (
    not exists (select 1 from public.profiles pr where pr.id = posts.user_id and pr.private)
    or exists (select 1 from public.follows f where f.follower = auth.uid() and f.following = posts.user_id and f.approved))));

revoke update on public.posts from authenticated;
grant update (posted, caption, video_path, thumb_path, proof_path) on public.posts to authenticated;
drop policy if exists "own posts update" on public.posts;
create policy "own posts update" on public.posts for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid()
    and (video_path is null or split_part(video_path, '/', 1) = auth.uid()::text)
    and (thumb_path is null or split_part(thumb_path, '/', 1) = auth.uid()::text)
    and (proof_path is null or split_part(proof_path, '/', 1) = auth.uid()::text));
create or replace function public.posts_24h_guard() returns trigger language plpgsql as $$
begin
  if new.posted and not old.posted and old.created_at < now() - interval '24 hours' then
    raise exception 'This session is over 24 hours old and can''t be posted.';
  end if;
  return new;
end $$;
drop trigger if exists posts_24h_guard on public.posts;
create trigger posts_24h_guard before update on public.posts
  for each row execute function public.posts_24h_guard();
notify pgrst, 'reload schema';

-- v5: schools (uOttawa, Carleton) as community groups.
alter table public.profiles add column if not exists school text;
alter table public.groups add column if not exists kind text not null default 'friends';
insert into public.groups (name, stakes, code, owner, kind)
  select 'University of Ottawa', '', 'UOTTAW', id, 'school' from public.profiles where handle like 'pollejelil%' order by created_at limit 1
  on conflict (code) do nothing;
insert into public.groups (name, stakes, code, owner, kind)
  select 'Carleton University', '', 'CARLTN', id, 'school' from public.profiles where handle like 'pollejelil%' order by created_at limit 1
  on conflict (code) do nothing;
notify pgrst, 'reload schema';

-- v6: recaps (a 60 second video you can add within 5 minutes of posting a verified session).
alter table public.posts add column if not exists recap_path text;
alter table public.posts add column if not exists recap_at timestamptz;
alter table public.posts add column if not exists posted_at timestamptz;
update public.posts set posted_at = created_at where posted and posted_at is null;
create or replace function public.posts_stamp() returns trigger language plpgsql as $$
begin
  if tg_op = 'INSERT' then
    new.posted_at := case when new.posted then now() else null end;
    new.recap_path := null; new.recap_at := null;
    return new;
  end if;
  if new.posted and not old.posted then new.posted_at := now(); else new.posted_at := old.posted_at; end if;
  if new.recap_path is distinct from old.recap_path then
    if new.recap_path is not null then
      if not (old.posted and old.verified) then raise exception 'Only posted, verified sessions can have a recap.'; end if;
      if now() > coalesce(old.posted_at, old.created_at) + interval '8 minutes' then raise exception 'The 5 minute recap window has closed.'; end if;
      new.recap_at := now();
    else
      new.recap_at := null;
    end if;
  else
    new.recap_at := old.recap_at;
  end if;
  return new;
end $$;
drop trigger if exists posts_stamp on public.posts;
create trigger posts_stamp before insert or update on public.posts for each row execute function public.posts_stamp();
grant update (posted, caption, video_path, thumb_path, proof_path, recap_path) on public.posts to authenticated;
drop policy if exists "own posts update" on public.posts;
create policy "own posts update" on public.posts for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid()
    and (video_path is null or split_part(video_path, '/', 1) = auth.uid()::text)
    and (thumb_path is null or split_part(thumb_path, '/', 1) = auth.uid()::text)
    and (proof_path is null or split_part(proof_path, '/', 1) = auth.uid()::text)
    and (recap_path is null or split_part(recap_path, '/', 1) = auth.uid()::text));
notify pgrst, 'reload schema';

-- v7: profile photos (stored in the videos bucket under the user's own folder).
alter table public.profiles add column if not exists avatar_path text;
drop policy if exists "own profile update" on public.profiles;
create policy "own profile update" on public.profiles for update to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id and (avatar_path is null or split_part(avatar_path, '/', 1) = auth.uid()::text));
notify pgrst, 'reload schema';

-- v8: report + block, auto-hide reported sessions, check-in codes.
alter table public.posts add column if not exists proof_code text;
alter table public.posts add column if not exists hidden boolean not null default false;

create table if not exists public.blocks (
  blocker uuid not null references public.profiles(id) on delete cascade,
  blocked uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (blocker, blocked),
  check (blocker <> blocked)
);
alter table public.blocks enable row level security;
grant select, insert, delete on public.blocks to authenticated;
drop policy if exists "see blocks" on public.blocks;
create policy "see blocks" on public.blocks for select to authenticated using (blocker = auth.uid() or blocked = auth.uid());
drop policy if exists "add blocks" on public.blocks;
create policy "add blocks" on public.blocks for insert to authenticated with check (blocker = auth.uid());
drop policy if exists "remove blocks" on public.blocks;
create policy "remove blocks" on public.blocks for delete to authenticated using (blocker = auth.uid());

create table if not exists public.reports (
  id uuid primary key default gen_random_uuid(),
  reporter uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  target_user uuid not null references public.profiles(id) on delete cascade,
  post_id uuid references public.posts(id) on delete set null,
  reason text not null,
  details text,
  status text not null default 'open',
  created_at timestamptz not null default now()
);
alter table public.reports enable row level security;
grant select, insert on public.reports to authenticated;
drop policy if exists "file reports" on public.reports;
create policy "file reports" on public.reports for insert to authenticated with check (reporter = auth.uid() and target_user <> auth.uid());
drop policy if exists "see own reports" on public.reports;
create policy "see own reports" on public.reports for select to authenticated using (reporter = auth.uid());
create unique index if not exists reports_once on public.reports (reporter, post_id) where post_id is not null;

-- 3 different people report a session: it gets hidden from everyone but its owner.
create or replace function public.reports_autohide() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.post_id is not null and (select count(distinct reporter) from public.reports where post_id = new.post_id) >= 3 then
    update public.posts set hidden = true where id = new.post_id;
  end if;
  return new;
end $$;
drop trigger if exists reports_autohide on public.reports;
create trigger reports_autohide after insert on public.reports for each row execute function public.reports_autohide();

-- Blocking removes follows both ways and stops new follows.
create or replace function public.blocks_cleanup() returns trigger language plpgsql security definer set search_path = public as $$
begin
  delete from public.follows where (follower = new.blocker and following = new.blocked) or (follower = new.blocked and following = new.blocker);
  return new;
end $$;
drop trigger if exists blocks_cleanup on public.blocks;
create trigger blocks_cleanup after insert on public.blocks for each row execute function public.blocks_cleanup();
create or replace function public.follows_block_guard() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.blocks where (blocker = new.following and blocked = new.follower) or (blocker = new.follower and blocked = new.following)) then
    raise exception 'You can''t follow this account.';
  end if;
  return new;
end $$;
drop trigger if exists follows_block_guard on public.follows;
create trigger follows_block_guard before insert on public.follows for each row execute function public.follows_block_guard();

-- Hidden sessions and sessions from people who blocked you are not readable.
drop policy if exists "posts readable" on public.posts;
create policy "posts readable" on public.posts for select to authenticated using (
  posts.user_id = auth.uid() or (posts.posted and not posts.hidden
    and not exists (select 1 from public.blocks b where b.blocker = posts.user_id and b.blocked = auth.uid())
    and (not exists (select 1 from public.profiles pr where pr.id = posts.user_id and pr.private)
      or exists (select 1 from public.follows f where f.follower = auth.uid() and f.following = posts.user_id and f.approved))));
notify pgrst, 'reload schema';
