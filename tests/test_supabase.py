"""Rules for the SQL migrations of Supabase projects (#159)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import SourceFile, SupabaseDetector
from zero_token_guard.detectors.supabase import _statements, is_supabase_sql

MIGRATION = "supabase/migrations/20260101000000_init.sql"


def found(text, name=MIGRATION):
    detector = SupabaseDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


@pytest.mark.parametrize(
    "name",
    [MIGRATION, "supabase/seed.sql", "apps/web/Supabase/migrations/1_x.SQL"],
)
def test_supabase_files(name):
    assert is_supabase_sql(Path(name))


@pytest.mark.parametrize(
    "name", ["migrations/1_init.sql", "db/schema.sql", "supabase/config.toml", "supabase.sql"]
)
def test_other_files(name):
    assert not is_supabase_sql(Path(name))


# --- ZTG-SB-001 -------------------------------------------------------------------------------


def test_table_without_rls():
    text = "create table public.notes (\n  id bigint primary key,\n  body text\n);\n"
    assert found(text) == [("ZTG-SB-001", 1)]


def test_the_message_names_the_table():
    detector = SupabaseDetector()
    text = 'create table if not exists "Notes" (id int);\n'
    (finding,) = detector.scan(SourceFile(Path(MIGRATION), text))
    assert finding.message.endswith("public.notes")


@pytest.mark.parametrize(
    "enable",
    [
        "alter table public.notes enable row level security;",
        "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;",
        'alter table if exists only "public"."notes" enable row level security;',
    ],
)
def test_table_with_rls(enable):
    assert found(f"create table notes (id int);\n{enable}\n") == []


@pytest.mark.parametrize(
    "create",
    [
        "create table private.audit (id int);",
        "create temp table scratch (id int);",
        "create temporary table scratch (id int);",
        "-- create table notes (id int);",
        "/* create table notes (id int); */",
    ],
)
def test_tables_that_are_not_reported(create):
    assert found(create + "\n") == []


def test_rls_turned_on_in_another_migration(tmp_path):
    folder = tmp_path / "supabase" / "migrations"
    folder.mkdir(parents=True)
    (folder / "2_rls.sql").write_text("alter table notes enable row level security;\n")
    path = folder / "1_init.sql"
    text = "create table notes (id int);\ncreate table tags (id int);\n"
    path.write_text(text)
    findings = SupabaseDetector().scan(SourceFile(path, text))
    assert [(f.rule_id, f.line) for f in findings] == [("ZTG-SB-001", 2)]


def test_a_changed_migration_is_read_again(tmp_path):
    folder = tmp_path / "supabase" / "migrations"
    folder.mkdir(parents=True)
    other = folder / "2_rls.sql"
    other.write_text("select 1;\n")
    path = folder / "1_init.sql"
    text = "create table notes (id int);\n"
    path.write_text(text)
    assert len(SupabaseDetector().scan(SourceFile(path, text))) == 1
    other.write_text("alter table notes enable row level security;\n-- now it is on\n")
    assert SupabaseDetector().scan(SourceFile(path, text)) == []


# --- ZTG-SB-002 -------------------------------------------------------------------------------


def test_rls_turned_off():
    text = "select 1;\nalter table public.notes disable row level security;\n"
    assert found(text) == [("ZTG-SB-002", 2)]


# --- ZTG-SB-003 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "policy",
    [
        'create policy "edit" on notes for update using (true);',
        'create policy "add" on notes for insert with check (true);',
        'create policy "all" on notes using ( true ) with check ((true));',
        'CREATE POLICY "gone" ON notes FOR DELETE TO anon USING (true);',
    ],
)
def test_open_policies(policy):
    assert found(policy + "\n") == [("ZTG-SB-003", 1)]


@pytest.mark.parametrize(
    "policy",
    [
        'create policy "read" on notes for select using (true);',
        'create policy "edit" on notes for update using (auth.uid() = user_id);',
        'create policy "svc" on notes for all to service_role using (true) with check (true);',
        'create policy "add" on notes for insert with check (true = is_admin());',
    ],
)
def test_policies_that_are_not_open(policy):
    assert found(policy + "\n") == []


# --- ZTG-SB-004 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "grant",
    [
        "grant all on table public.notes to anon;",
        "GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO anon, authenticated;",
        'grant all on notes to "authenticated", anon;',
    ],
)
def test_every_right_to_anon(grant):
    assert found(grant + "\n") == [("ZTG-SB-004", 1)]


@pytest.mark.parametrize(
    "grant",
    [
        "grant select on public.notes to anon;",
        "grant all on public.notes to authenticated;",
        "grant all on public.notes to service_role;",
    ],
)
def test_other_grants(grant):
    assert found(grant + "\n") == []


# --- ZTG-SB-005 -------------------------------------------------------------------------------


def test_security_definer_without_search_path():
    text = (
        "create or replace function public.is_admin()\n"
        "returns boolean language plpgsql security definer as $$\n"
        "begin\n"
        "  return exists (select 1 from admins where id = auth.uid());\n"
        "end;\n"
        "$$;\n"
    )
    assert found(text) == [("ZTG-SB-005", 1)]


@pytest.mark.parametrize(
    "function",
    [
        "create function f() returns int language sql security definer"
        " set search_path = '' as $$ select 1 $$;",
        "create function f() returns int language sql security invoker as $$ select 1 $$;",
        "create function f() returns int language sql as $body$ select 'security definer' $body$;",
    ],
)
def test_functions_that_are_not_reported(function):
    assert found(function + "\n") == []


# --- statements -------------------------------------------------------------------------------


def test_statements_keep_strings_and_bodies_whole():
    text = (
        "insert into t values ('a;b', \"c;d\"); -- one; two\n"
        "create function f() returns int as $fn$ select 1; select 2; $fn$ language sql;\n"
        "/* a; comment */ select 3\n"
    )
    assert [line for line, _ in _statements(text)] == [1, 2, 3]
    statements = [statement.strip() for _, statement in _statements(text)]
    assert statements[0] == "insert into t values ('a;b', \"c;d\")"
    assert "select 1; select 2;" in statements[1]
    assert "comment" not in statements[2] and "select 3" in statements[2]


def test_statement_lines():
    text = "".join(f"select {n};\n\n" for n in range(500))
    assert [line for line, _ in _statements(text)] == list(range(1, 1000, 2))


def test_an_unclosed_string_ends_the_file():
    assert [line for line, _ in _statements("select 1;\nselect 'open;\n")] == [1, 2]
