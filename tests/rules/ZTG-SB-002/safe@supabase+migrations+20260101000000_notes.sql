alter table public.notes enable row level security;

create policy "Owners read their notes" on public.notes
  for select to authenticated using ((select auth.uid()) = user_id);
