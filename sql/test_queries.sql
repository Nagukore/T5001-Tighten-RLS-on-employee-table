-- =============================================================================
-- TASK-5001: Verification queries for employees RLS policies
-- =============================================================================
-- Run each block in the Supabase SQL editor (or psql against the same DB).
-- Each block simulates a logged-in user by setting the JWT claims that
-- auth.uid() reads from, then switching to the `authenticated` role.
--
-- Replace the sample UUIDs below with real ids from your employees table:
--   employee_uuid  -> supabase_user_id of a plain employee, e.g. 'aaaa...'
--   manager_uuid   -> supabase_user_id of that employee's manager
--   admin_uuid     -> supabase_user_id of a user with role = 'admin'
--   other_uuid     -> supabase_user_id of some unrelated employee
--
-- After each test, run `reset role;` to drop back to your normal (superuser)
-- session before setting up the next scenario.
-- =============================================================================


-- -----------------------------------------------------------------------------
-- Scenario A: logged in as a regular employee
-- -----------------------------------------------------------------------------
set local "request.jwt.claims" = '{"sub":"employee_uuid","role":"authenticated"}';
set local role authenticated;

-- Expected: returns exactly 1 row - the employee's own row.
select * from public.employees where supabase_user_id = 'employee_uuid';

-- Expected: returns 0 rows - employees cannot see a colleague's row.
select * from public.employees where supabase_user_id = 'other_uuid';

-- Expected: fails / 0 rows affected - only admins can insert.
insert into public.employees (supabase_user_id, name, role, department, manager_id)
values ('other_uuid', 'Test Employee', 'employee', 'Sales', 'manager_uuid');

-- Expected: fails / 0 rows affected - only admins can update.
update public.employees set department = 'Marketing' where supabase_user_id = 'employee_uuid';

-- Expected: fails / 0 rows affected - only admins can delete.
delete from public.employees where supabase_user_id = 'employee_uuid';

reset role;


-- -----------------------------------------------------------------------------
-- Scenario B: logged in as a manager
-- -----------------------------------------------------------------------------
set local "request.jwt.claims" = '{"sub":"manager_uuid","role":"authenticated"}';
set local role authenticated;

-- Expected: returns the manager's own row (via employees_select_own).
select * from public.employees where supabase_user_id = 'manager_uuid';

-- Expected: returns all rows where manager_id = manager_uuid, i.e. their reports.
select * from public.employees where manager_id = 'manager_uuid';

-- Expected: returns 0 rows - managers cannot see employees outside their team
-- (and who are not themselves).
select * from public.employees where supabase_user_id = 'other_uuid';

-- Expected: fails / 0 rows affected - managers are not admins, cannot update.
update public.employees set department = 'Marketing' where manager_id = 'manager_uuid';

reset role;


-- -----------------------------------------------------------------------------
-- Scenario C: logged in as an admin
-- -----------------------------------------------------------------------------
set local "request.jwt.claims" = '{"sub":"admin_uuid","role":"authenticated"}';
set local role authenticated;

-- Expected: returns the admin's own row.
select * from public.employees where supabase_user_id = 'admin_uuid';

-- Expected: succeeds - admins can insert new employee rows.
insert into public.employees (supabase_user_id, name, role, department, manager_id)
values ('other_uuid', 'New Hire', 'employee', 'Sales', 'manager_uuid');

-- Expected: succeeds - admins can update any employee row.
update public.employees set department = 'Marketing' where supabase_user_id = 'employee_uuid';

-- Expected: succeeds - admins can delete any employee row.
delete from public.employees where supabase_user_id = 'other_uuid';

reset role;


-- -----------------------------------------------------------------------------
-- Scenario D: unauthenticated (anon)
-- -----------------------------------------------------------------------------
set local role anon;

-- Expected: fails with a permission error - anon has no grants on the table.
select * from public.employees;

reset role;


-- -----------------------------------------------------------------------------
-- Scenario E: column-level constraints (as admin, so RLS itself isn't the
-- thing under test - only the CHECK constraints are)
-- -----------------------------------------------------------------------------
set local "request.jwt.claims" = '{"sub":"admin_uuid","role":"authenticated"}';
set local role authenticated;

-- Expected: fails - employees_role_check rejects roles outside the known set.
insert into public.employees (supabase_user_id, name, role, department, manager_id)
values ('other_uuid', 'Bad Role', 'superuser', 'Sales', 'manager_uuid');

-- Expected: fails - employees_not_own_manager_check rejects self-management.
insert into public.employees (supabase_user_id, name, role, department, manager_id)
values ('other_uuid', 'Self Managed', 'employee', 'Sales', 'other_uuid');

reset role;
