create or replace function public.is_admin()
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  return exists (select 1 from public.admins where user_id = auth.uid());
end;
$$;
