-- =============================================================================
-- TASK-5001: Tighten RLS on employees table
-- =============================================================================
-- Assumed schema:
--   employees (
--     id                bigint / uuid primary key,
--     supabase_user_id  uuid references auth.users(id),  -- the employee's own login
--     name              text,
--     role              text,   -- e.g. 'employee', 'manager', 'admin'
--     department        text,
--     manager_id        uuid    -- auth.uid() of this employee's manager
--   )
--
-- Access rules implemented below:
--   1. Employees can SELECT only their own row.
--   2. Managers can SELECT rows of employees who report to them.
--   3. Only admins can INSERT / UPDATE / DELETE employee rows.
--   4. The anon (unauthenticated) role has no access at all.
-- =============================================================================


-- -----------------------------------------------------------------------------
-- 1. Enable row level security
-- -----------------------------------------------------------------------------
alter table public.employees enable row level security;

-- Also apply RLS to the table owner, so admin scripts run as the table owner
-- don't accidentally bypass the policies below.
alter table public.employees force row level security;


-- -----------------------------------------------------------------------------
-- 2. Helper function: is_admin()
-- -----------------------------------------------------------------------------
-- Policies that need to check "is the current user an admin" must look up the
-- caller's own employees row. Doing that lookup directly inside a policy would
-- re-trigger RLS on employees and recurse. SECURITY DEFINER lets this function
-- read the table as its owner, bypassing RLS, to safely answer that one
-- question without opening up the table.
create or replace function public.is_admin()
returns boolean
language sql
security definer
set search_path = public
stable
as $$
  select exists (
    select 1
    from public.employees
    where supabase_user_id = auth.uid()
      and role = 'admin'
  );
$$;

revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated;


-- -----------------------------------------------------------------------------
-- 3. SELECT policies
-- -----------------------------------------------------------------------------

-- Employees can see their own row.
drop policy if exists employees_select_own on public.employees;
create policy employees_select_own
  on public.employees
  for select
  to authenticated
  using (supabase_user_id = auth.uid());

-- Managers can see the rows of employees who report to them.
drop policy if exists managers_select_reports on public.employees;
create policy managers_select_reports
  on public.employees
  for select
  to authenticated
  using (manager_id = auth.uid());


-- -----------------------------------------------------------------------------
-- 4. Write policies (admins only)
-- -----------------------------------------------------------------------------

drop policy if exists admins_insert on public.employees;
create policy admins_insert
  on public.employees
  for insert
  to authenticated
  with check (public.is_admin());

drop policy if exists admins_update on public.employees;
create policy admins_update
  on public.employees
  for update
  to authenticated
  using (public.is_admin())
  with check (public.is_admin());

drop policy if exists admins_delete on public.employees;
create policy admins_delete
  on public.employees
  for delete
  to authenticated
  using (public.is_admin());


-- -----------------------------------------------------------------------------
-- 5. Column-level integrity constraints
-- -----------------------------------------------------------------------------
-- These sit alongside RLS: RLS controls which rows/actions a role may touch,
-- these constraints keep the data itself sane regardless of who writes it.

-- role must be one of the values the policies above actually understand.
alter table public.employees drop constraint if exists employees_role_check;
alter table public.employees
  add constraint employees_role_check
  check (role in ('employee', 'manager', 'admin'));

-- an employee can't be listed as their own manager.
alter table public.employees drop constraint if exists employees_not_own_manager_check;
alter table public.employees
  add constraint employees_not_own_manager_check
  check (manager_id is null or manager_id <> supabase_user_id);


-- -----------------------------------------------------------------------------
-- 6. Lock down grants
-- -----------------------------------------------------------------------------
-- Remove any broad default/legacy grants so table access is governed only by
-- the RLS policies above. anon gets nothing; authenticated gets the
-- privileges needed to exercise the policies (RLS still filters every row).
revoke all on public.employees from anon;
revoke all on public.employees from public;

grant select, insert, update, delete on public.employees to authenticated;
