-- Sentinel: live intrusion alerts for the registry.
-- Sends phone push alerts through ntfy and keeps a 90-day alert history.
-- Before running this, add the Vault secrets listed in supabase/SENTINEL.md.
-- Every trigger here is wrapped so that an alert failure never blocks a member's action.

create extension if not exists pg_net with schema extensions;
create extension if not exists pg_cron with schema pg_catalog;

create schema if not exists sentinel;
revoke all on schema sentinel from public, anon, authenticated;

-- ---------------------------------------------------------------- tables

create table if not exists sentinel.alerts (
  id           bigserial primary key,
  created_at   timestamptz not null default now(),
  last_seen    timestamptz not null default now(),
  source       text not null,
  severity     text not null check (severity in ('critical', 'high', 'medium', 'low')),
  title        text not null,
  body         text not null default '',
  dedupe_key   text not null,
  repeat_count integer not null default 0,
  sent         boolean not null default false,
  digested     boolean not null default false
);
create index if not exists alerts_dedupe_idx on sentinel.alerts (dedupe_key, created_at desc);
create index if not exists alerts_created_idx on sentinel.alerts (created_at desc);

create table if not exists sentinel.state (
  key        text primary key,
  value      jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists sentinel.known_ips (
  user_id    uuid not null,
  ip         text not null,
  first_seen timestamptz not null default now(),
  last_seen  timestamptz not null default now(),
  primary key (user_id, ip)
);

create table if not exists sentinel.github_deliveries (
  id          text primary key,
  received_at timestamptz not null default now()
);

insert into sentinel.state (key, value)
values ('installed_at', to_jsonb(now()))
on conflict (key) do nothing;

-- ---------------------------------------------------------------- helpers

create or replace function sentinel.secret(p_name text)
returns text language sql stable security definer set search_path = '' as $$
  select decrypted_secret from vault.decrypted_secrets where name = p_name limit 1;
$$;

create or replace function sentinel.is_staff(p_user uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.profiles
    where id = p_user and role in ('moderator', 'super_admin')
  );
$$;

-- Posts one notification to ntfy using its JSON publish format.
create or replace function sentinel.send_ntfy(p_title text, p_body text, p_priority integer, p_tags text[])
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_topic  text := sentinel.secret('sentinel_ntfy_topic');
  v_server text := coalesce(sentinel.secret('sentinel_ntfy_server'), 'https://ntfy.sh');
  v_token  text := sentinel.secret('sentinel_ntfy_token');
  v_head   jsonb := jsonb_build_object('Content-Type', 'application/json');
begin
  if v_topic is null then
    raise warning 'sentinel: Vault secret sentinel_ntfy_topic is missing, alert not sent';
    return;
  end if;
  if v_token is not null then
    v_head := v_head || jsonb_build_object('Authorization', 'Bearer ' || v_token);
  end if;
  perform net.http_post(
    url     := rtrim(v_server, '/') || '/',
    headers := v_head,
    body    := jsonb_build_object(
      'topic',    v_topic,
      'title',    left(p_title, 250),
      'message',  left(coalesce(nullif(p_body, ''), p_title), 3500),
      'priority', p_priority,
      'tags',     to_jsonb(p_tags)
    )
  );
end;
$$;

-- Records an alert and pushes it, unless the same dedupe_key already fired within p_cooldown.
-- Low alerts are only recorded; they go out in the daily digest.
create or replace function sentinel.raise(
  p_source text, p_severity text, p_title text, p_body text,
  p_key text, p_cooldown interval default interval '1 hour')
returns bigint language plpgsql security definer set search_path = '' as $$
declare
  v_id bigint;
begin
  perform pg_advisory_xact_lock(hashtext('sentinel:' || p_key));

  select id into v_id from sentinel.alerts
  where dedupe_key = p_key and created_at > now() - p_cooldown
  order by created_at desc limit 1;

  if v_id is not null then
    update sentinel.alerts set repeat_count = repeat_count + 1, last_seen = now() where id = v_id;
    return v_id;
  end if;

  insert into sentinel.alerts (source, severity, title, body, dedupe_key)
  values (p_source, p_severity, p_title, coalesce(p_body, ''), p_key)
  returning id into v_id;

  if p_severity <> 'low' then
    perform sentinel.send_ntfy(
      upper(p_severity) || ': ' || p_title,
      p_body,
      case p_severity when 'critical' then 5 when 'high' then 5 else 3 end,
      case p_severity when 'critical' then array['rotating_light', p_source]
                      when 'high'     then array['warning', p_source]
                      else array['mag', p_source] end
    );
    update sentinel.alerts set sent = true where id = v_id;
  end if;
  return v_id;
end;
$$;

-- Never lets an alert failure break the caller (used by triggers).
create or replace function sentinel.try_raise(
  p_source text, p_severity text, p_title text, p_body text,
  p_key text, p_cooldown interval default interval '1 hour')
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform sentinel.raise(p_source, p_severity, p_title, p_body, p_key, p_cooldown);
exception when others then
  raise warning 'sentinel: could not raise alert %: %', p_key, sqlerrm;
end;
$$;

create or replace function sentinel.actor()
returns text language sql stable security definer set search_path = '' as $$
  select coalesce(
    (select coalesce(u.email, u.id::text) from auth.users u where u.id = auth.uid()),
    'no signed-in user (' || current_user || ')');
$$;

-- ---------------------------------------------------------------- instant database alerts

-- Staff roles: any change to profiles.role, or a new profile created as staff.
create or replace function sentinel.on_profile_role()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'INSERT' and new.role in ('moderator', 'super_admin') then
    perform sentinel.try_raise('database', 'critical',
      'New account created with staff role ' || new.role,
      'Profile ' || new.id || ' was created as ' || new.role || ' by ' || sentinel.actor() || '.',
      'role:' || new.id || ':' || new.role, interval '10 minutes');
  elsif tg_op = 'UPDATE' and new.role is distinct from old.role then
    perform sentinel.try_raise('database',
      case when new.role in ('moderator', 'super_admin') then 'critical' else 'high' end,
      'Staff role changed: ' || coalesce(old.role, 'none') || ' to ' || coalesce(new.role, 'none'),
      'Profile ' || new.id || ' changed from ' || coalesce(old.role, 'none') || ' to ' ||
        coalesce(new.role, 'none') || ' by ' || sentinel.actor() || '.',
      'role:' || new.id || ':' || coalesce(new.role, 'none'), interval '10 minutes');
  end if;
  return null;
exception when others then
  raise warning 'sentinel: role trigger failed: %', sqlerrm;
  return null;
end;
$$;

-- Ownership: a second owner added to a dog, an owner removed, or an owner swapped.
create or replace function sentinel.on_dog_owner()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_others integer;
begin
  if tg_op = 'INSERT' then
    select count(*) into v_others from public.dog_owners
    where dog_id = new.dog_id and user_id is distinct from new.user_id;
    if v_others > 0 then
      perform sentinel.try_raise('database', 'high',
        'Owner added to a dog that already has one',
        'Dog ' || new.dog_id || ' gained owner ' || new.user_id || ' (by ' || sentinel.actor() || ').',
        'owner-add:' || new.dog_id || ':' || new.user_id, interval '1 hour');
    end if;
  elsif tg_op = 'UPDATE' and new.user_id is distinct from old.user_id then
    perform sentinel.try_raise('database', 'high',
      'Dog owner swapped',
      'Dog ' || new.dog_id || ' owner changed from ' || old.user_id || ' to ' || new.user_id ||
        ' (by ' || sentinel.actor() || ').',
      'owner-swap:' || new.dog_id || ':' || new.user_id, interval '1 hour');
  elsif tg_op = 'DELETE' then
    perform sentinel.try_raise('database', 'medium',
      'Dog owner removed',
      'Owner ' || old.user_id || ' was removed from dog ' || old.dog_id || ' (by ' || sentinel.actor() || ').',
      'owner-del:' || old.dog_id || ':' || old.user_id, interval '1 hour');
  end if;
  return null;
exception when others then
  raise warning 'sentinel: owner trigger failed: %', sqlerrm;
  return null;
end;
$$;

-- Ownership claims: every decision is recorded; a decision by a non-staff account is critical.
create or replace function sentinel.on_dog_claim()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_by_staff boolean;
begin
  if new.status is distinct from old.status and new.status <> 'pending' then
    v_by_staff := new.decided_by is not null and sentinel.is_staff(new.decided_by);
    perform sentinel.try_raise('database',
      case when not v_by_staff then 'critical'
           when new.status = 'approved' then 'medium'
           else 'low' end,
      case when not v_by_staff then 'Ownership claim decided by a non-staff account'
           else 'Ownership claim ' || new.status end,
      'Claim ' || new.id || ' for dog ' || new.dog_id || ' by user ' || new.user_id || ' is now ' ||
        new.status || '. Decided by ' || coalesce(new.decided_by::text, 'unknown') ||
        ' (' || coalesce(new.decided_role, 'no role') || '), session user ' || sentinel.actor() || '.',
      'claim:' || new.id || ':' || new.status, interval '1 hour');
  end if;
  return null;
exception when others then
  raise warning 'sentinel: claim trigger failed: %', sqlerrm;
  return null;
end;
$$;

-- Staff account takeover signs: password or email changed, or an MFA factor removed.
create or replace function sentinel.on_auth_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if sentinel.is_staff(new.id) then
    if new.encrypted_password is distinct from old.encrypted_password then
      perform sentinel.try_raise('auth', 'high', 'Staff password changed',
        'The password for staff account ' || coalesce(new.email, new.id::text) || ' was changed.',
        'staff-pw:' || new.id, interval '10 minutes');
    end if;
    if new.email is distinct from old.email then
      perform sentinel.try_raise('auth', 'critical', 'Staff email changed',
        'Staff account ' || new.id || ' email changed from ' || coalesce(old.email, 'none') ||
          ' to ' || coalesce(new.email, 'none') || '.',
        'staff-email:' || new.id, interval '10 minutes');
    end if;
  end if;
  return null;
exception when others then
  raise warning 'sentinel: auth user trigger failed: %', sqlerrm;
  return null;
end;
$$;

create or replace function sentinel.on_mfa_factor()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if sentinel.is_staff(old.user_id) then
    perform sentinel.try_raise('auth', 'high', 'Staff MFA factor removed',
      'An MFA factor was removed from staff account ' || old.user_id || '.',
      'staff-mfa:' || old.user_id, interval '10 minutes');
  end if;
  return null;
exception when others then
  raise warning 'sentinel: mfa trigger failed: %', sqlerrm;
  return null;
end;
$$;

-- Attach triggers only where the table and columns exist, so the migration never fails half-way.
do $$
begin
  if to_regclass('public.profiles') is not null then
    drop trigger if exists sentinel_profile_role on public.profiles;
    create trigger sentinel_profile_role after insert or update of role on public.profiles
      for each row execute function sentinel.on_profile_role();
  else
    raise warning 'sentinel: public.profiles not found, role alerts skipped';
  end if;

  if to_regclass('public.dog_owners') is not null then
    drop trigger if exists sentinel_dog_owner on public.dog_owners;
    create trigger sentinel_dog_owner after insert or update or delete on public.dog_owners
      for each row execute function sentinel.on_dog_owner();
  else
    raise warning 'sentinel: public.dog_owners not found, owner alerts skipped';
  end if;

  if to_regclass('public.dog_claims') is not null then
    drop trigger if exists sentinel_dog_claim on public.dog_claims;
    create trigger sentinel_dog_claim after update of status on public.dog_claims
      for each row execute function sentinel.on_dog_claim();
  else
    raise warning 'sentinel: public.dog_claims not found, claim alerts skipped';
  end if;

  begin
    drop trigger if exists sentinel_auth_user on auth.users;
    create trigger sentinel_auth_user after update of encrypted_password, email on auth.users
      for each row execute function sentinel.on_auth_user();
    drop trigger if exists sentinel_mfa_factor on auth.mfa_factors;
    create trigger sentinel_mfa_factor after delete on auth.mfa_factors
      for each row execute function sentinel.on_mfa_factor();
  exception when others then
    raise warning 'sentinel: could not add auth triggers (%), staff account alerts skipped', sqlerrm;
  end;
end $$;

-- Schema tampering: any CREATE, ALTER or DROP outside the sentinel schema, including RLS policies.
create or replace function sentinel.on_ddl()
returns event_trigger language plpgsql security definer set search_path = '' as $$
declare
  r record;
begin
  for r in select * from pg_event_trigger_ddl_commands() loop
    if coalesce(r.schema_name, '') in ('public', 'auth', 'storage')
       or r.command_tag like '%POLICY%' then
      perform sentinel.try_raise('database', 'high',
        'Schema change: ' || r.command_tag,
        r.command_tag || ' on ' || coalesce(r.object_identity, '?') || ' by database role ' || session_user ||
          '. Expected if you just ran a migration.',
        'ddl:' || r.command_tag || ':' || coalesce(r.object_identity, '?'), interval '30 minutes');
    end if;
  end loop;
exception when others then
  raise warning 'sentinel: ddl trigger failed: %', sqlerrm;
end;
$$;

create or replace function sentinel.on_drop()
returns event_trigger language plpgsql security definer set search_path = '' as $$
declare
  r record;
begin
  for r in select * from pg_event_trigger_dropped_objects() loop
    if r.original and coalesce(r.schema_name, '') in ('public', 'auth', 'storage') then
      perform sentinel.try_raise('database', 'high',
        'Dropped: ' || r.object_type || ' ' || coalesce(r.object_identity, '?'),
        'Dropped by database role ' || session_user || '. Expected if you just ran a migration.',
        'drop:' || coalesce(r.object_identity, '?'), interval '30 minutes');
    end if;
  end loop;
exception when others then
  raise warning 'sentinel: drop trigger failed: %', sqlerrm;
end;
$$;

do $$
begin
  drop event trigger if exists sentinel_ddl;
  create event trigger sentinel_ddl on ddl_command_end execute function sentinel.on_ddl();
  drop event trigger if exists sentinel_drop;
  create event trigger sentinel_drop on sql_drop execute function sentinel.on_drop();
exception when others then
  raise warning 'sentinel: could not add event triggers (%), schema alerts will rely on logs only', sqlerrm;
end $$;

-- ---------------------------------------------------------------- functions the Edge Functions call
-- Exposed through the API in public, but callable only with the service role key.

create or replace function public.sentinel_raise(
  p_source text, p_severity text, p_title text, p_body text, p_key text, p_cooldown_minutes integer default 60)
returns bigint language sql security definer set search_path = '' as $$
  select sentinel.raise(p_source, p_severity, p_title, p_body, p_key, make_interval(mins => p_cooldown_minutes));
$$;

create or replace function public.sentinel_state_get(p_key text)
returns jsonb language sql stable security definer set search_path = '' as $$
  select value from sentinel.state where key = p_key;
$$;

create or replace function public.sentinel_state_set(p_key text, p_value jsonb)
returns void language sql security definer set search_path = '' as $$
  insert into sentinel.state (key, value, updated_at) values (p_key, p_value, now())
  on conflict (key) do update set value = excluded.value, updated_at = now();
$$;

-- Returns true the first time a staff member is seen on an IP.
create or replace function public.sentinel_staff_ip_is_new(p_user uuid, p_ip text)
returns boolean language plpgsql security definer set search_path = '' as $$
declare
  v_new boolean;
begin
  insert into sentinel.known_ips (user_id, ip) values (p_user, p_ip)
  on conflict (user_id, ip) do update set last_seen = now()
  returning (xmax = 0) into v_new;
  return v_new;
end;
$$;

create or replace function public.sentinel_staff()
returns table (id uuid, role text) language sql stable security definer set search_path = '' as $$
  select id, role from public.profiles where role in ('moderator', 'super_admin');
$$;

create or replace function public.sentinel_signup_stats()
returns table (last_hour bigint, hourly_avg_7d numeric) language sql stable security definer set search_path = '' as $$
  select
    (select count(*) from auth.users where created_at > now() - interval '1 hour'),
    (select count(*)::numeric / 168 from auth.users
      where created_at > now() - interval '7 days' and created_at <= now() - interval '1 hour');
$$;

-- Returns true the first time a GitHub delivery id is seen (blocks replays).
create or replace function public.sentinel_github_delivery_is_new(p_id text)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  insert into sentinel.github_deliveries (id) values (p_id);
  return true;
exception when unique_violation then
  return false;
end;
$$;

do $$
declare
  f text;
begin
  foreach f in array array[
    'public.sentinel_raise(text, text, text, text, text, integer)',
    'public.sentinel_state_get(text)',
    'public.sentinel_state_set(text, jsonb)',
    'public.sentinel_staff_ip_is_new(uuid, text)',
    'public.sentinel_staff()',
    'public.sentinel_signup_stats()',
    'public.sentinel_github_delivery_is_new(text)'
  ] loop
    execute format('revoke all on function %s from public, anon, authenticated', f);
    execute format('grant execute on function %s to service_role', f);
  end loop;
end $$;

-- ---------------------------------------------------------------- scheduled jobs

-- Daily digest: low alerts plus a count of everything from the last 24 hours.
create or replace function sentinel.send_digest()
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_counts text;
  v_lows   text;
begin
  select string_agg(severity || ': ' || n, ', ' order by severity) into v_counts
  from (select severity, count(*) n from sentinel.alerts
        where created_at > now() - interval '24 hours' group by severity) s;

  select string_agg('- ' || title || case when repeat_count > 0 then ' (x' || (repeat_count + 1) || ')' else '' end,
                    E'\n' order by created_at)
    into v_lows
  from (select * from sentinel.alerts
        where severity = 'low' and not digested and created_at > now() - interval '48 hours'
        order by created_at limit 40) l;

  perform sentinel.send_ntfy(
    'Registry daily security digest',
    'Last 24 hours: ' || coalesce(v_counts, 'no alerts') || E'\n\n' || coalesce(v_lows, 'No low-priority items.'),
    2, array['clipboard']);

  update sentinel.alerts set digested = true where severity = 'low' and not digested;
end;
$$;

-- Alerts if the 2-minute checker has stopped reporting in.
create or replace function sentinel.check_heartbeat()
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_last timestamptz;
begin
  select (value ->> 'at')::timestamptz into v_last from sentinel.state where key = 'poll_ok';
  if v_last is null then
    select updated_at into v_last from sentinel.state where key = 'installed_at';
  end if;
  if v_last < now() - interval '15 minutes' then
    perform sentinel.raise('sentinel', 'high', 'Sentinel log checker is not running',
      'No successful log check since ' || v_last || '. Supabase log alerts are blind until it recovers.',
      'heartbeat', interval '6 hours');
  end if;
end;
$$;

do $$
begin
  perform cron.schedule('sentinel-poll', '*/2 * * * *', $job$
    select net.http_post(
      url := sentinel.secret('sentinel_project_url') || '/functions/v1/sentinel-poll',
      headers := jsonb_build_object('Content-Type', 'application/json',
                                    'x-sentinel-secret', sentinel.secret('sentinel_cron_secret')),
      body := '{}'::jsonb,
      timeout_milliseconds := 55000);
  $job$);
  perform cron.schedule('sentinel-heartbeat', '*/5 * * * *', 'select sentinel.check_heartbeat()');
  perform cron.schedule('sentinel-digest', '0 14 * * *', 'select sentinel.send_digest()');
  perform cron.schedule('sentinel-prune', '30 3 * * *', $job$
    delete from sentinel.alerts where created_at < now() - interval '90 days';
    delete from sentinel.github_deliveries where received_at < now() - interval '7 days';
  $job$);
end $$;
