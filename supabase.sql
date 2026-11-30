-- 탕탕 온라인 계정 설정: Supabase 대시보드 > SQL Editor 에 전체를 붙여 넣고 Run (여러 번 실행해도 됩니다)
-- 표는 직접 읽거나 쓸 수 없고, 아래 함수로만 자기 계정에 접근합니다.
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.tg_accounts (
  key          text primary key,                 -- 소문자 아이디
  name         text not null,
  pw_hash      text not null,                    -- bcrypt
  save         jsonb not null default '{}'::jsonb,
  rev          integer not null default 1,       -- 저장 버전 (다른 기기와 충돌 방지)
  fails        integer not null default 0,
  locked_until timestamptz,
  created_at   timestamptz not null default now()
);
create table if not exists public.tg_sessions (
  token_hash text primary key,
  key        text not null references public.tg_accounts(key) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.tg_accounts enable row level security;
alter table public.tg_sessions enable row level security;
revoke all on public.tg_accounts, public.tg_sessions from anon, authenticated;

create or replace function public.tg_new_session(p_key text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare t text := encode(gen_random_bytes(32), 'hex');
begin
  insert into tg_sessions(token_hash, key) values (encode(digest(t, 'sha256'), 'hex'), p_key);
  return t;
end $$;

create or replace function public.tg_session_key(p_token text) returns text
language sql security definer set search_path = public, extensions as $$
  select key from tg_sessions where token_hash = encode(digest(p_token, 'sha256'), 'hex')
$$;

-- 비밀번호 확인 (10번 틀리면 5분 잠금). 결과: 'ok' | 'nouser' | 'locked' | 'badpw'
create or replace function public.tg_check_pw(p_key text, p_pw text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare a tg_accounts;
begin
  select * into a from tg_accounts where key = p_key for update;
  if not found then return 'nouser'; end if;
  if a.locked_until is not null and a.locked_until > now() then return 'locked'; end if;
  if a.pw_hash <> crypt(p_pw, a.pw_hash) then
    update tg_accounts set fails = case when fails >= 9 then 0 else fails + 1 end,
      locked_until = case when fails >= 9 then now() + interval '5 minutes' else null end where key = p_key;
    return 'badpw';
  end if;
  update tg_accounts set fails = 0, locked_until = null where key = p_key;
  return 'ok';
end $$;

create or replace function public.tg_signup(p_name text, p_pw text, p_save jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare k text := lower(p_name);
begin
  if p_name is null or p_name !~ '^[A-Za-z0-9_]{2,16}$' then return jsonb_build_object('ok', false, 'error', 'name'); end if;
  if p_pw is null or length(p_pw) < 4 or length(p_pw) > 64 then return jsonb_build_object('ok', false, 'error', 'pw'); end if;
  if length(coalesce(p_save, '{}'::jsonb)::text) > 20000 then return jsonb_build_object('ok', false, 'error', 'big'); end if;
  insert into tg_accounts(key, name, pw_hash, save) values (k, p_name, crypt(p_pw, gen_salt('bf', 10)), coalesce(p_save, '{}'::jsonb))
    on conflict (key) do nothing;
  if not found then return jsonb_build_object('ok', false, 'error', 'taken'); end if;
  return jsonb_build_object('ok', true, 'name', p_name, 'token', tg_new_session(k), 'save', coalesce(p_save, '{}'::jsonb), 'rev', 1);
end $$;

create or replace function public.tg_login(p_name text, p_pw text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare k text := lower(p_name); r text; a tg_accounts;
begin
  r := tg_check_pw(k, p_pw);
  if r <> 'ok' then return jsonb_build_object('ok', false, 'error', r); end if;
  select * into a from tg_accounts where key = k;
  return jsonb_build_object('ok', true, 'name', a.name, 'token', tg_new_session(k), 'save', a.save, 'rev', a.rev);
end $$;

create or replace function public.tg_load(p_token text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a tg_accounts;
begin
  select * into a from tg_accounts where key = tg_session_key(p_token);
  if not found then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  return jsonb_build_object('ok', true, 'name', a.name, 'save', a.save, 'rev', a.rev);
end $$;

create or replace function public.tg_save(p_token text, p_save jsonb, p_rev integer) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare k text := tg_session_key(p_token); a tg_accounts;
begin
  if k is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  if p_save is null or length(p_save::text) > 20000 then return jsonb_build_object('ok', false, 'error', 'big'); end if;
  update tg_accounts set save = p_save, rev = rev + 1 where key = k and rev = p_rev returning * into a;
  if found then return jsonb_build_object('ok', true, 'rev', a.rev); end if;
  select * into a from tg_accounts where key = k;   -- 다른 기기에서 먼저 저장함
  return jsonb_build_object('ok', false, 'error', 'conflict', 'save', a.save, 'rev', a.rev);
end $$;

create or replace function public.tg_logout(p_token text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from tg_sessions where token_hash = encode(digest(p_token, 'sha256'), 'hex');
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.tg_delete(p_token text, p_pw text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare k text := tg_session_key(p_token); r text;
begin
  if k is null then return jsonb_build_object('ok', false, 'error', 'session'); end if;
  r := tg_check_pw(k, p_pw);
  if r <> 'ok' then return jsonb_build_object('ok', false, 'error', r); end if;
  delete from tg_accounts where key = k;
  return jsonb_build_object('ok', true);
end $$;

-- 내부용 함수는 외부에서 호출할 수 없게 하고, 게임이 쓰는 함수만 허용
revoke execute on function public.tg_new_session(text), public.tg_session_key(text), public.tg_check_pw(text, text) from public, anon, authenticated;
grant execute on function public.tg_signup(text, text, jsonb), public.tg_login(text, text), public.tg_load(text),
  public.tg_save(text, jsonb, integer), public.tg_logout(text), public.tg_delete(text, text) to anon;
