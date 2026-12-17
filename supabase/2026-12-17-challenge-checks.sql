-- Monthly challenge check-offs: one row per member per day they completed it
create table if not exists public.challenge_checks (
  user_id uuid not null references public.profiles(id) on delete cascade default auth.uid(),
  challenge text not null,
  day date not null,
  created_at timestamptz not null default now(),
  primary key (user_id, challenge, day)
);
alter table public.challenge_checks enable row level security;
drop policy if exists "Members read challenge checks" on public.challenge_checks;
create policy "Members read challenge checks" on public.challenge_checks for select to authenticated using (true);
drop policy if exists "Members add own challenge checks" on public.challenge_checks;
create policy "Members add own challenge checks" on public.challenge_checks for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "Members remove own challenge checks" on public.challenge_checks;
create policy "Members remove own challenge checks" on public.challenge_checks for delete to authenticated using (auth.uid() = user_id);
grant select, insert, delete on public.challenge_checks to authenticated;
notify pgrst, 'reload schema';
