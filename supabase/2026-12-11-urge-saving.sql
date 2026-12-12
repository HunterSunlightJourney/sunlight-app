-- 1. Each log gets the phone's id so a retried upload can never be saved twice
alter table public.urge_logs add column if not exists client_id text;
create unique index if not exists urge_logs_client_id_key on public.urge_logs(client_id);

-- 2. Save an urge log and add 1 to the overcome count in one step, on the server
create or replace function public.log_urge(p jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare uid uuid := auth.uid(); r urge_logs; n integer;
begin
  if uid is null then raise exception 'not signed in'; end if;
  insert into urge_logs(user_id, client_id, outcome, emotion, location, platform, trigger_type, what_happened, next_time, log_time)
  values (uid, p->>'client_id', p->>'outcome', p->>'emotion', p->>'location', p->>'platform', p->>'trigger_type', p->>'what_happened', p->>'next_time', p->>'log_time')
  on conflict (client_id) do nothing
  returning * into r;
  if found then
    if r.outcome = 'overcome' then
      update profiles set urges_count = coalesce(urges_count, 0) + 1 where id = uid returning urges_count into n;
    end if;
  else
    select * into r from urge_logs where client_id = p->>'client_id' and user_id = uid;
  end if;
  if n is null then select urges_count into n from profiles where id = uid; end if;
  return jsonb_build_object('log', to_jsonb(r), 'urges_count', coalesce(n, 0));
end $$;

-- 3. Add a reflection to one of your own logs
create or replace function public.update_urge_reflection(p_key text, p_wh text, p_nx text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r urge_logs;
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  update urge_logs set what_happened = p_wh, next_time = p_nx
   where user_id = auth.uid() and (client_id = p_key or id::text = p_key)
  returning * into r;
  if not found then raise exception 'urge log % not found', p_key; end if;
  return to_jsonb(r);
end $$;

revoke all on function public.log_urge(jsonb) from public, anon;
revoke all on function public.update_urge_reflection(text, text, text) from public, anon;
grant execute on function public.log_urge(jsonb) to authenticated;
grant execute on function public.update_urge_reflection(text, text, text) to authenticated;

-- 4. Let members update their own profile (badges, photo, bio), and admins any profile,
--    without letting anyone make themselves an admin
create or replace function public.is_admin()
returns boolean language sql security definer stable set search_path = public as $$
  select coalesce((select is_admin from profiles where id = auth.uid()), false)
$$;
grant execute on function public.is_admin() to authenticated;

drop policy if exists "Users update own profile" on public.profiles;
create policy "Users update own profile" on public.profiles for update to authenticated
  using (auth.uid() = id) with check (auth.uid() = id);
drop policy if exists "Admins update any profile" on public.profiles;
create policy "Admins update any profile" on public.profiles for update to authenticated
  using (public.is_admin()) with check (public.is_admin());

create or replace function public.protect_admin_flag()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.is_admin is distinct from old.is_admin and auth.uid() is not null and not public.is_admin() then
    raise exception 'only admins can change admin status';
  end if;
  return new;
end $$;
drop trigger if exists protect_admin_flag on public.profiles;
create trigger protect_admin_flag before update on public.profiles
  for each row execute function public.protect_admin_flag();

-- 5. Members can edit reflections on their own logs
drop policy if exists "Members update own urge logs" on public.urge_logs;
create policy "Members update own urge logs" on public.urge_logs for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- 6. Repair counts: nobody shows fewer than the overcome urges they actually logged
update public.profiles p set urges_count = c.n
  from (select user_id, count(*)::int n from public.urge_logs where outcome = 'overcome' group by user_id) c
 where c.user_id = p.id and coalesce(p.urges_count, 0) < c.n;

notify pgrst, 'reload schema';
