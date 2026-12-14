create or replace function public.is_admin()
returns boolean
language plpgsql
security definer
as $$
begin
  return exists (select 1 from admins where user_id = auth.uid());
end;
$$;
