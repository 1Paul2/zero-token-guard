"""Python vulnerability rules (issue #18). Examples per rule live in tests/rules/ (#21)."""

import io
import json
from pathlib import Path

import pytest

from zero_token_guard.detectors import PythonRulesDetector, SourceFile, default_detectors
from zero_token_guard.hook import main
from zero_token_guard.rules import all_rules


def ids(code, name="app.py"):
    return [f.rule_id for f in PythonRulesDetector().scan(SourceFile(Path(name), code))]


def test_enabled_by_default_and_only_for_python():
    assert any(isinstance(d, PythonRulesDetector) for d in default_detectors())
    assert PythonRulesDetector().handles(Path("app.py"))
    assert not PythonRulesDetector().handles(Path("app.js"))


def test_every_rule_has_full_metadata():
    rules = [rule for rule in all_rules() if rule.detector == "python"]
    assert [rule.rule_id for rule in rules] == [f"ZTG-PY-00{n}" for n in range(1, 7)]
    assert all(rule.problems() == [] for rule in rules)


@pytest.mark.parametrize("code", ["def broken(:\n    pass\n", "x = '\\N{nope}'\n", ""])
def test_files_that_do_not_parse_are_skipped(code):
    assert ids(code) == []


# --- ZTG-PY-001 SQL injection ---------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute(f"SELECT * FROM t WHERE id = {i}")',
        'cur.execute("SELECT * FROM t WHERE id = " + str(i))',
        'cur.execute("SELECT * FROM t WHERE id = %s" % i)',
        'cur.execute("SELECT * FROM t WHERE id = {}".format(i))',
        'cur.executemany("INSERT INTO t VALUES (" + v + ")", rows)',
        "User.objects.raw(f\"SELECT * FROM users WHERE name = '{name}'\")",
        'pd.read_sql(f"SELECT * FROM {table}", conn)',
        'session.execute(text(f"DELETE FROM t WHERE id = {i}"))',
        'q = f"SELECT {col} FROM t"\ncur.execute(q)',
        'q = "SELECT * FROM t WHERE "\nq += "name = \'" + name + "\'"\ncur.execute(q)',
        'def f(cur, x):\n    q = "SELECT " + x\n    cur.execute(q)\n',
    ],
)
def test_sql_built_from_input(code):
    assert ids(code) == ["ZTG-PY-001"]


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute("SELECT * FROM t WHERE id = %s", (i,))',
        'cur.execute("SELECT * FROM t WHERE id = ?", [i])',
        'cur.execute("SELECT * FROM t WHERE id = :id", {"id": i})',
        'cur.execute("SELECT * " + "FROM t")',
        "cur.execute(f\"SELECT * FROM t {'LIMIT 1'}\")",
        'c = "AND a = 1" if x else ""\ncur.execute(f"SELECT * FROM t WHERE b = ? {c}", [b])',
        "cur.execute(QUERY, params)",
        'execute(f"run {job}")',  # a function called execute, not a cursor method
        'log.info(f"SELECT * FROM t WHERE id = {i}")',
    ],
)
def test_parameterized_or_constant_sql(code):
    assert ids(code) == []


def test_variable_from_another_function_is_not_mixed_up():
    code = (
        "def a(x):\n    q = 'SELECT ' + x\n    return q\n\n"
        "def b(cur):\n    q = 'SELECT 1'\n    cur.execute(q)\n"
    )
    assert ids(code) == []


# --- ZTG-PY-002 eval / exec -----------------------------------------------------------------


@pytest.mark.parametrize("code", ["eval(user_input)", "exec(code, {})", "eval(f'{a} + {b}')"])
def test_eval_on_input(code):
    assert ids(code) == ["ZTG-PY-002"]


@pytest.mark.parametrize(
    "code", ["eval('1 + 1')", "ast.literal_eval(text)", "model.eval()", "self.exec(cmd)"]
)
def test_safe_eval_lookalikes(code):
    assert ids(code) == []


# --- ZTG-PY-003 command injection -----------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'subprocess.run(f"ls {path}", shell=True)',
        'subprocess.Popen("ping " + host, shell=True)',
        "subprocess.check_output(cmd, shell=True)",
        "subprocess.call(args=cmd, shell=True)",
        "run(cmd, shell=use_shell)",
        'os.system("rm -rf " + folder)',
        "os.popen(command)",
    ],
)
def test_shell_with_input(code):
    assert ids(code) == ["ZTG-PY-003"]


@pytest.mark.parametrize(
    "code",
    [
        'subprocess.run(["ls", path])',
        'subprocess.run(f"ls {path}", shell=False)',
        'subprocess.run("ls -la", shell=True)',
        'subprocess.run(["ls", "-la"], shell=True)',
        'os.system("clear")',
        "asyncio.run(main(), debug=True)",
    ],
)
def test_safe_commands(code):
    assert ids(code) == []


# --- ZTG-PY-004 TLS -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "requests.get(url, verify=False)",
        "requests.post(url, json=data, verify=False)",
        "session.request('GET', url, verify=False)",
        "httpx.Client(verify=False)",
        "ctx = ssl._create_unverified_context()",
    ],
)
def test_tls_checks_disabled(code):
    assert ids(code) == ["ZTG-PY-004"]


@pytest.mark.parametrize(
    "code",
    ["requests.get(url)", "requests.get(url, verify='ca.pem')", "jwt.decode(t, verify=False)"],
)
def test_tls_checks_kept(code):
    assert ids(code) == []


# --- ZTG-PY-005 deserialization -------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "pickle.loads(data)",
        "pickle.load(f)",
        "dill.loads(blob)",
        "yaml.load(text)",
        "yaml.load(text, Loader=yaml.Loader)",
        "yaml.load(text, yaml.UnsafeLoader)",
        "yaml.unsafe_load(text)",
    ],
)
def test_unsafe_deserialization(code):
    assert ids(code) == ["ZTG-PY-005"]


@pytest.mark.parametrize(
    "code",
    [
        "json.loads(data)",
        "yaml.safe_load(text)",
        "yaml.load(text, Loader=yaml.SafeLoader)",
        "yaml.load(text, Loader=MyLoader)",
        "pickle.dumps(obj)",
    ],
)
def test_safe_deserialization(code):
    assert ids(code) == []


# --- ZTG-PY-006 DEBUG -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "reported"),
    [
        ("settings.py", True),
        ("myproject/settings/production.py", True),
        ("config/base.py", True),
        ("settings_prod.py", True),
        ("settings_dev.py", False),
        ("settings/local.py", False),
        ("tests/settings.py", False),
        ("app.py", False),
    ],
)
def test_debug_only_in_production_settings(name, reported):
    assert ids("DEBUG = True\n", name) == (["ZTG-PY-006"] if reported else [])


def test_debug_from_the_environment_is_fine():
    assert ids('DEBUG = os.environ.get("DEBUG") == "1"\n', "settings.py") == []
    assert ids("def f():\n    DEBUG = True\n", "settings.py") == []


# --- output ---------------------------------------------------------------------------------


def test_findings_point_at_the_call_line():
    code = "import os\n\n\ndef f(x):\n    return eval(x)\n"
    [finding] = PythonRulesDetector().scan(SourceFile(Path("a.py"), code))
    assert (finding.line, finding.cwe) == (5, "CWE-95")


def test_hook_end_to_end(tmp_path):
    path = tmp_path / "db.py"
    path.write_text(
        "def find(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n",
        encoding="utf-8",
    )
    payload = {"tool_name": "Edit", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == 2
    assert stderr.getvalue().decode().splitlines()[1] == (
        "db.py:2  ZTG-PY-001 SQL injection (CWE-89)  "
        "use a parameterized query: execute(sql, params) with placeholders, never string building"
    )
