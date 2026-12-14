create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users,
  body text
);

alter table public.notes enable row level security;

create policy "Owners read their notes" on public.notes
  for select to authenticated using ((select auth.uid()) = user_id);
