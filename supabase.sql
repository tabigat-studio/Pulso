-- PULSO: таблица и правила доступа для Supabase.
-- 1) Замени malyuskinyt@gmail.com на свою почту (ниже, в pulso_is_owner).
-- 2) Вставь весь файл в Supabase → SQL Editor → Run.

create table if not exists public.pulso_docs (
  path        text primary key,
  parent      text not null,
  data        jsonb not null,
  updated_at  timestamptz not null default now()
);
create index if not exists pulso_docs_parent on public.pulso_docs (parent);
alter table public.pulso_docs replica identity full;

-- Главный админ (владелец сети)
create or replace function public.pulso_is_owner() returns boolean
language sql stable as $$
  select lower(coalesce(auth.jwt() ->> 'email', '')) = lower('malyuskinyt@gmail.com')
$$;

-- Кто может писать документ: каждый — только свои записи
create or replace function public.pulso_can_write(p text) returns boolean
language sql stable as $$
  select case
    when auth.uid() is null then false
    when split_part(p, '/', 1) = 'data'  then split_part(p, '/', 2) = 'users' and split_part(p, '/', 3) = auth.uid()::text
    when split_part(p, '/', 1) = 'pics'  then split_part(p, '/', 2) = auth.uid()::text
    when split_part(p, '/', 1) = 'owner' then public.pulso_is_owner()
    -- Роли и назначения может изменять только владелец платформы.
    when split_part(p, '/', 1) = 'grants' then public.pulso_is_owner()
    else array_length(string_to_array(p, '/'), 1) = 2 and split_part(p, '/', 2) = auth.uid()::text
  end
$$;

alter table public.pulso_docs enable row level security;

drop policy if exists pulso_read   on public.pulso_docs;
drop policy if exists pulso_insert on public.pulso_docs;
drop policy if exists pulso_update on public.pulso_docs;
drop policy if exists pulso_delete on public.pulso_docs;

-- Читать могут все вошедшие, кроме чужих личных данных (сохранённое, настройки)
create policy pulso_read on public.pulso_docs for select to authenticated
  using (split_part(path, '/', 1) <> 'data' or split_part(path, '/', 3) = auth.uid()::text);
create policy pulso_insert on public.pulso_docs for insert to authenticated
  with check (public.pulso_can_write(path) and parent = regexp_replace(path, '/[^/]+$', ''));
create policy pulso_update on public.pulso_docs for update to authenticated
  using (public.pulso_can_write(path))
  with check (public.pulso_can_write(path) and parent = regexp_replace(path, '/[^/]+$', ''));
create policy pulso_delete on public.pulso_docs for delete to authenticated
  using (public.pulso_can_write(path));

-- Живое обновление ленты
do $$ begin
  alter publication supabase_realtime add table public.pulso_docs;
exception when duplicate_object then null; end $$;

-- ===== Личные сообщения =====
create table if not exists public.pulso_messages (
  id          bigint generated always as identity primary key,
  sender      uuid not null default auth.uid(),
  recipient   uuid not null,
  body        text not null check (char_length(body) between 1 and 2000),
  created_at  timestamptz not null default now(),
  read_at     timestamptz
);
create index if not exists pulso_messages_pair on public.pulso_messages (sender, recipient, created_at);
create index if not exists pulso_messages_to on public.pulso_messages (recipient, read_at);
alter table public.pulso_messages enable row level security;
alter table public.pulso_messages replica identity full;

drop policy if exists pulso_msg_read   on public.pulso_messages;
drop policy if exists pulso_msg_send   on public.pulso_messages;
drop policy if exists pulso_msg_mark   on public.pulso_messages;
drop policy if exists pulso_msg_delete on public.pulso_messages;
-- Сообщение видят только отправитель и получатель
create policy pulso_msg_read on public.pulso_messages for select to authenticated
  using (sender = auth.uid() or recipient = auth.uid());
create policy pulso_msg_send on public.pulso_messages for insert to authenticated
  with check (sender = auth.uid() and recipient <> auth.uid());
-- Получатель отмечает прочитанное
create policy pulso_msg_mark on public.pulso_messages for update to authenticated
  using (recipient = auth.uid()) with check (recipient = auth.uid());
-- Своё сообщение можно удалить
create policy pulso_msg_delete on public.pulso_messages for delete to authenticated
  using (sender = auth.uid());

do $$ begin
  alter publication supabase_realtime add table public.pulso_messages;
exception when duplicate_object then null; end $$;

-- ===== Удаление аккаунта (по кнопке в меню) =====
create or replace function public.pulso_delete_me() returns void
language plpgsql security definer set search_path = public as $$
declare u text := auth.uid()::text;
begin
  if u is null then raise exception 'not signed in'; end if;
  delete from public.pulso_docs
   where (array_length(string_to_array(path, '/'), 1) = 2 and split_part(path, '/', 2) = u and split_part(path, '/', 1) <> 'owner')
      or path like 'pics/' || u || '/%'
      or path like 'data/users/' || u || '/%';
  delete from public.pulso_messages where sender = auth.uid() or recipient = auth.uid();
  delete from auth.users where id = auth.uid();
end $$;
revoke all on function public.pulso_delete_me() from public;
grant execute on function public.pulso_delete_me() to authenticated;
-- Получатель может менять только отметку «прочитано»
revoke update on public.pulso_messages from authenticated;
grant update (read_at) on public.pulso_messages to authenticated;


-- ===== PULSO security hardening: single owner, moderator hierarchy, unique usernames =====
-- IMPORTANT: replace malyuskinyt@gmail.com in pulso_is_owner() above with Daniel's
-- verified login email BEFORE running this SQL. The display name alone is not authentication.

create unique index if not exists pulso_profiles_unique_nick
  on public.pulso_docs (lower(trim(data ->> 'nick')))
  where path like 'profiles/%'
    and coalesce(trim(data ->> 'nick'), '') <> '';

create or replace function public.pulso_can_write(p text) returns boolean
language sql stable security definer set search_path = public as $$
  select case
    when auth.uid() is null then false
    when split_part(p, '/', 1) = 'owner' then public.pulso_is_owner()
    when split_part(p, '/', 1) = 'grants' then public.pulso_is_owner()
    when split_part(p, '/', 1) = 'profiles' then split_part(p, '/', 2) = auth.uid()::text
    when split_part(p, '/', 1) = 'pics' then split_part(p, '/', 2) = auth.uid()::text
    when split_part(p, '/', 1) = 'data' then split_part(p, '/', 2) = 'users' and split_part(p, '/', 3) = auth.uid()::text
    when split_part(p, '/', 1) in ('feed','comments','likes','follows','mod','reports','stories','votes')
      then split_part(p, '/', 2) = auth.uid()::text
    else array_length(string_to_array(p, '/'), 1) = 2
      and split_part(p, '/', 2) = auth.uid()::text
  end
$$;

drop policy if exists pulso_insert on public.pulso_docs;
drop policy if exists pulso_update on public.pulso_docs;
drop policy if exists pulso_delete on public.pulso_docs;

create policy pulso_insert on public.pulso_docs for insert to authenticated
  with check (public.pulso_can_write(path)
    and parent = regexp_replace(path, '/[^/]+$', ''));
create policy pulso_update on public.pulso_docs for update to authenticated
  using (public.pulso_can_write(path))
  with check (public.pulso_can_write(path)
    and parent = regexp_replace(path, '/[^/]+$', ''));
create policy pulso_delete on public.pulso_docs for delete to authenticated
  using (public.pulso_can_write(path));

-- Owner identity is tied to the verified email in pulso_is_owner(), not a user-editable profile name.
