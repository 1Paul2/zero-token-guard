"""Python vulnerability rules (issue #18). Examples per rule live in tests/rules/ (#21)."""

import io
import json
from pathlib import Path

import pytest

from zero_token_guard.detectors import PythonRulesDetector, SourceFile, default_detectors
from zero_token_guard.hook import main
from zero_token_guard.rules import all_rules

#: Rules of medium severity about options that many examples here have: test_small_settings.py.
SMALL_SETTINGS = {"ZTG-PY-051", "ZTG-PY-052"}


def ids(code, name="app.py"):
    found = PythonRulesDetector().scan(SourceFile(Path(name), code))
    return [f.rule_id for f in found if f.rule_id not in SMALL_SETTINGS]


def test_enabled_by_default_and_only_for_python():
    assert any(isinstance(d, PythonRulesDetector) for d in default_detectors())
    assert PythonRulesDetector().handles(Path("app.py"))
    assert not PythonRulesDetector().handles(Path("app.js"))


def test_every_rule_has_full_metadata():
    rules = [rule for rule in all_rules() if rule.detector == "python"]
    assert [rule.rule_id for rule in rules] == [f"ZTG-PY-{n:03d}" for n in range(1, 55)]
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
    assert "ZTG-PY-004" not in ids(code)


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


FLASK = "from flask import Flask\napp = Flask(__name__)\n"


@pytest.mark.parametrize(
    "run",
    [
        "app.run(debug=True)",
        "app.run(host='0.0.0.0', port=80, debug=True)",
        "app.run(debug=1)",
        "if __name__ == '__main__':\n    app.run(debug=True)",
        "def main():\n    application.run(debug=True)",
        "socketio.run(app, debug=True)",
    ],
)
def test_flask_debugger_turned_on(run):
    assert ids(FLASK + run + "\n") == ["ZTG-PY-006"]
    assert ids("import flask\napp = flask.Flask(__name__)\n" + run + "\n") == ["ZTG-PY-006"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (FLASK + "app.run()\n", "app.py"),
        (FLASK + "app.run(debug=False)\n", "app.py"),
        (FLASK + "app.run(debug=0)\n", "app.py"),
        (FLASK + "app.run(debug=os.environ.get('FLASK_DEBUG') == '1')\n", "app.py"),
        (FLASK + "app.run(debug=settings.DEBUG)\n", "app.py"),
        ("server.run(debug=True)\n", "app.py"),  # not a Flask module
        (FLASK + "import subprocess\nsubprocess.run(['ls'], debug=True)\n", "app.py"),
        (FLASK + "import asyncio\nasyncio.run(main(), debug=True)\n", "app.py"),
        (FLASK + "import uvicorn\nuvicorn.run(asgi, debug=True)\n", "app.py"),
        (FLASK + "app.run(debug=True)\n", "tests/test_app.py"),
        (FLASK + "app.run(debug=True)\n", "examples/hello.py"),
        (FLASK + "app.run(debug=True)\n", "run_dev.py"),
        (FLASK + "class DevServer:\n    def start(self):\n        app.run(debug=True)\n", "srv.py"),
    ],
)
def test_flask_debugger_left_alone(code, name):
    assert ids(code, name) == []


def test_debug_from_the_environment_is_fine():
    assert ids('DEBUG = os.environ.get("DEBUG") == "1"\n', "settings.py") == []
    assert ids("def f():\n    DEBUG = True\n", "settings.py") == []


# --- ZTG-PY-007 secret written to a log (#46) -----------------------------------------------


def in_function(line):
    return f"import logging, traceback\n\ndef view(user):\n    {line}\n"


@pytest.mark.parametrize(
    "line",
    [
        "logger.info('login %s %s', user, password)",
        "logging.debug(f'token={token}')",
        "self.logger.warning('key: ' + settings.SECRET_KEY)",
        "log.info('form %s', request.form['password'])",
        "logger.info('creds %s', str(credentials))",
        "app.logger.error('api key %s', api_key)",
        "_log.debug('auth', extra={'value': user.access_token})",
        "audit_logger.info('new %s', privateKey)",
    ],
)
def test_secret_in_log_reported(line):
    assert ids(in_function(line)) == ["ZTG-PY-007"]


@pytest.mark.parametrize(
    "line",
    [
        "logger.info('token length %d', len(token))",  # the value is hidden by a call
        "logger.info('masked %s', mask(token))",
        "logger.info('has password: %s', password is not None)",  # only a yes or no
        "logger.info('hash %s', password_hash)",  # the last word decides
        "logger.info('tokens %d', token_count)",
        "logger.info('tokenizer %s', tokenizer)",
        "logger.info('password changed for %s', user.name)",  # only the message mentions it
        "print(password)",  # printing is a program's output, not a log
        "results.info(password)",  # not a logger
        "login.info(password)",
    ],
)
def test_secret_in_log_not_reported(line):
    assert ids(in_function(line)) == []


def test_secret_name_words():
    from zero_token_guard.detectors.common.names import is_secret_name

    for name in ["password", "DB_PASSWORD", "accessToken", "API_KEY", "apiKey", "secret"]:
        assert is_secret_name(name), name
    for name in ["passwordHash", "token_count", "tokens", "keyboard", "secretary", "monkey"]:
        assert not is_secret_name(name), name


# --- ZTG-PY-012 HTML with request data (#128) -----------------------------------------------


def flask_view(body, route="/hi", signature=""):
    lines = "\n".join("    " + line for line in body.splitlines())
    return (
        "from flask import Flask, request, make_response\nfrom markupsafe import Markup, escape\n"
        f"app = Flask(__name__)\n\n@app.route('{route}')\ndef hi({signature}):\n{lines}\n"
    )


def django_view(body):
    return f"from django.http import HttpResponse\n\ndef show(request):\n    {body}\n"


@pytest.mark.parametrize(
    "code",
    [
        flask_view("name = request.args.get('name')\nreturn f'<h1>Hi {name}</h1>'"),
        flask_view("return '<h1>Hi ' + request.args['name'] + '</h1>'"),
        flask_view("return '<h1>Hi %s</h1>' % request.args['name'], 404"),
        flask_view("return '<h1>Hi {}</h1>'.format(request.args['name'])"),
        flask_view("page = '<h1>Hi '\npage += request.form['name']\nreturn page"),
        flask_view("return f'<h1>Hi {name}</h1>'", "/hi/<name>", "name"),
        flask_view("return make_response(f\"<p>{request.args['q']}</p>\")"),
        flask_view("text = Markup('<b>' + request.args['q'] + '</b>')"),
        django_view("return HttpResponse('<b>' + request.GET['q'] + '</b>')"),
        django_view("return HttpResponse(request.GET['q'])"),
        django_view("return mark_safe('<b>%s</b>' % request.GET.get('q'))"),
        "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\n"
        "app = FastAPI()\n\n"
        "@app.get('/hi/{name}', response_class=HTMLResponse)\ndef hi(name: str):\n"
        "    return f'<h1>Hi {name}</h1>'\n",
        "import jinja2\nfrom flask import Flask\nenv = jinja2.Environment(autoescape=False)\n",
        "from fastapi import FastAPI\nfrom jinja2 import Environment\nenv = Environment()\n",
        "from flask import Flask\napp = Flask(__name__)\napp.jinja_env.autoescape = False\n",
    ],
)
def test_html_with_request_data(code):
    assert ids(code) == ["ZTG-PY-012"]


@pytest.mark.parametrize(
    "code",
    [
        flask_view("return '<h1>Hi</h1>'"),
        flask_view("return f\"<h1>Hi {escape(request.args['name'])}</h1>\""),
        flask_view("name = escape(request.args['name'])\nreturn f'<h1>Hi {name}</h1>'"),
        flask_view("return f'<h1>{title}</h1>'"),  # not from the request
        flask_view("return {'name': request.args['name']}"),  # JSON
        flask_view("return f'<h1>Post {number}</h1>'", "/post/<int:number>", "number"),
        flask_view("return f'<h1>Post {number}</h1>'", "/post/<number>", "number: int"),
        flask_view("return make_response(request.get_json())"),
        flask_view("return render_template('hi.html', name=request.args['name'])"),
        django_view("return HttpResponse('ok')"),
        django_view("return HttpResponse(request.GET['q'], content_type='text/plain')"),
        django_view("return format_html('<b>{}</b>', request.GET['q'])"),
        "def label(name):\n    return f'<b>{name}</b>'\n",  # not a view
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/hi/{name}')\n"
        "def hi(name: str):\n    return f'<h1>Hi {name}</h1>'\n",  # sent as JSON
        "from jinja2 import Environment\nenv = Environment()\n",  # it may write code, not HTML
        "from flask import Flask\nfrom jinja2 import Environment\n"
        "env = Environment(autoescape=True)\n",
        "from flask import Flask\nfrom jinja2 import Environment\nenv = Environment(**options)\n",
    ],
)
def test_safe_html_not_reported(code):
    assert ids(code) == []


# --- ZTG-PY-013 template injection (#129) ---------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "def hi(name):\n    return render_template_string('<h1>Hi ' + name + '</h1>')\n",
        "def hi(name):\n    page = f'<h1>Hi {name}</h1>'\n"
        "    return render_template_string(page)\n",
        "def hi():\n    return render_template_string(request.form['page'])\n",
        "import jinja2\ndef hi(name):\n    return jinja2.Template(f'Hi {name}').render()\n",
        "from jinja2 import Template\ndef hi(name):\n"
        "    return Template('Hi %s' % name).render()\n",
        "from mako.template import Template\ndef hi(name):\n"
        "    return Template(text='Hi ' + name)\n",
        "from jinja2 import Environment\ndef hi(name):\n"
        "    return Environment().from_string('Hi ' + name).render()\n",
        # A parameter with the name of a constant of the module is not the constant.
        "NAME = 'Ana'\ndef hi(NAME):\n    return render_template_string('Hi ' + NAME)\n",
    ],
)
def test_template_injection(code):
    assert ids(code) == ["ZTG-PY-013"]


@pytest.mark.parametrize(
    "code",
    [
        "def hi(name):\n    return render_template_string('<h1>Hi {{ name }}</h1>', name=name)\n",
        "PAGE = '<h1>{{ name }}</h1>'\ndef hi(name):\n"
        "    return render_template_string('<html>' + PAGE, name=name)\n",
        "from jinja2 import Template\ndef hi(path):\n    return Template(path.read_text())\n",
        "from string import Template\ndef hi(name):\n    return Template('Hi ' + name)\n",
        "def hi(name):\n    return Template('Hi ' + name)\n",  # a class of the project
        "def color(code):\n    return Color.from_string('#' + code)\n",
    ],
)
def test_safe_templates_not_reported(code):
    assert ids(code) == []


def test_constant_of_the_module_in_a_query():
    code = "TABLE = 'users'\ndef find(db):\n    db.execute(f'SELECT * FROM {TABLE}')\n"
    assert ids(code) == []
    assert ids(code.replace("find(db)", "find(db, TABLE)")) == ["ZTG-PY-001"]


# --- input that the function checks (#130) --------------------------------------------------


def fetch_view(*lines):
    return flask_view("\n".join(["url = request.args['url']", *lines, "requests.get(url)"]))


@pytest.mark.parametrize(
    "code",
    [
        fetch_view("if urlparse(url).hostname not in HOSTS:\n    abort(400)"),
        fetch_view("host = urlparse(url).hostname", "if host not in HOSTS:\n    abort(400)"),
        fetch_view("parts = urlparse(url)", "if parts.netloc != HOST:\n    abort(400)"),
        fetch_view("if not is_safe_url(url):\n    abort(400)"),
        fetch_view("validate_url(url)"),
        fetch_view("if not url.startswith('https://api.example.com/'):\n    abort(400)"),
        flask_view(
            "path = (FOLDER / request.args['f']).resolve()\n"
            "if not path.is_relative_to(FOLDER):\n    abort(400)\nreturn open(path).read()"
        ),
        flask_view("requests.get(f'{API_URL}/users/{name}')", "/u/<name>", "name"),
        flask_view("requests.get(API_URL + '/users/' + name)", "/u/<name>", "name"),
        flask_view("requests.get('%s/users/%s' % (API_URL, name))", "/u/<name>", "name"),
        flask_view("requests.get('http://{}/u/{}'.format(HOST, name))", "/u/<name>", "name"),
    ],
)
def test_checked_input_not_reported(code):
    assert ids(code) == []


@pytest.mark.parametrize(
    "code",
    [
        fetch_view("if not url:\n    abort(400)"),
        fetch_view("if not url.startswith('https://'):\n    abort(400)"),
        fetch_view("if len(url) > 100:\n    abort(400)"),
        fetch_view("if user not in ALLOWED:\n    abort(400)"),
        flask_view("requests.get(f'https://{name}/users')", "/u/<name>", "name"),
        flask_view("requests.get(name + '/users')", "/u/<name>", "name"),
    ],
)
def test_input_without_a_real_check(code):
    assert ids(code) == ["ZTG-PY-010"]


# --- FastAPI, async clients and drivers (#130) ----------------------------------------------


def fastapi_view(signature, *lines, before=""):
    body = "\n".join("    " + line for line in lines)
    return (
        "from enum import Enum\nfrom typing import Annotated, Literal\n"
        "import aiohttp, httpx, requests\n"
        "from fastapi import Depends, FastAPI, Query, Request\nfrom pydantic import BaseModel\n"
        f"app = FastAPI()\n{before}\n@app.post('/preview')\nasync def preview({signature}):\n"
        f"{body}\n"
    )


BODY = "class Body(BaseModel):\n    url: str\n    page: int\n"


@pytest.mark.parametrize(
    "code",
    [
        fastapi_view("url: str", "return requests.get(url).text"),
        fastapi_view("url: str | None = None", "return requests.get(url).text"),
        fastapi_view("url: str = Query(...)", "return httpx.Client().get(url).text"),
        fastapi_view("url: str", "client = httpx.AsyncClient()", "return await client.get(url)"),
        fastapi_view(
            "url: str",
            "async with aiohttp.ClientSession() as session:",
            "    async with session.get(url) as answer:",
            "        return await answer.text()",
        ),
        fastapi_view("url: str, client: httpx.AsyncClient", "return await client.get(url)"),
        fastapi_view(
            "url: str", "return await client.get(url)", before="client = httpx.AsyncClient()"
        ),
        fastapi_view("body: Body", "return requests.get(body.url).text", before=BODY),
        fastapi_view("request: Body", "return requests.get(request.url).text", before=BODY),
        fastapi_view("body: PreviewIn", "return requests.get(body.url).text"),  # another file
    ],
)
def test_fastapi_input_reaches_the_server_request(code):
    assert ids(code) == ["ZTG-PY-010"]


@pytest.mark.parametrize(
    "code",
    [
        fastapi_view("page: int", "return requests.get(f'https://{page}.example.com')"),
        fastapi_view("page: int | None", "return requests.get(f'https://{page}.example.com')"),
        fastapi_view(
            "kind: Literal['a', 'b']", "return requests.get(f'https://{kind}.example.com')"
        ),
        fastapi_view(
            "kind: Kind",
            "return requests.get(f'https://{kind}.example.com')",
            before="class Kind(str, Enum):\n    A = 'a'\n",
        ),
        fastapi_view(
            "kind: str = Query(pattern='^[a-z]+$')", "return requests.get(f'https://{kind}.a.com')"
        ),
        fastapi_view(
            "body: Body", "return requests.get(f'https://{body.page}.a.com')", before=BODY
        ),
        fastapi_view(
            "body: Body",
            "return requests.get(body.url)",
            before=BODY
            + "    @field_validator('url')\n    def known(cls, url):\n        return check(url)\n",
        ),
        fastapi_view(
            "body: Body",
            "if body.url not in ALLOWED:",
            "    raise Error()",
            "return requests.get(body.url)",
            before=BODY,
        ),
        fastapi_view("url: str = Depends(service_url)", "return requests.get(url)"),
        fastapi_view("url: Annotated[str, Depends(service_url)]", "return requests.get(url)"),
        fastapi_view(
            "path: str", "client = httpx.AsyncClient(base_url=API)", "return await client.get(path)"
        ),
        fastapi_view("url: str", "return cache.get(url)"),
        "def fetch(url: str):\n    return requests.get(url)\n",  # not a view
        # The connection to a database of SQLAlchemy has the same name as the one of requests.
        "import requests\nfrom fastapi import FastAPI\nfrom sqlalchemy.orm import Session\n"
        "app = FastAPI()\n\n@app.get('/users')\ndef show(name: str):\n"
        "    with Session() as db:\n        return db.get(name)\n",
    ],
)
def test_safe_fastapi_views_not_reported(code):
    assert ids(code) == []


def test_upload_saved_with_the_name_of_the_client():
    code = fastapi_view("file: UploadFile", "open(f'uploads/{file.filename}', 'wb')")
    assert ids(code) == ["ZTG-PY-009"]


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("await conn.fetchrow(f'SELECT * FROM users WHERE name = {name}')", ["ZTG-PY-001"]),
        ("await conn.fetchval('DELETE FROM users WHERE name = ' + name)", ["ZTG-PY-001"]),
        ("await conn.fetch('SELECT * FROM users WHERE name = $1', name)", []),
        ("await client.fetch(f'https://api.example.com/{name}')", []),
        ("await asyncio.create_subprocess_shell(f'ping {name}')", ["ZTG-PY-003"]),
        ("await asyncio.create_subprocess_shell('df -h')", []),
        ("await asyncio.create_subprocess_exec('ping', name)", []),
    ],
)
def test_async_drivers_and_commands(code, expected):
    assert ids(f"async def run(conn, name):\n    {code}\n") == expected


# --- ZTG-PY-014 passwords with a fast hash (#133) -------------------------------------------


def store(*lines, before="import hashlib, bcrypt"):
    return f"{before}\n\ndef store(user, password, salt):\n" + "".join(f"    {x}\n" for x in lines)


@pytest.mark.parametrize(
    "code",
    [
        store("return hashlib.md5(password.encode()).hexdigest()"),
        store("return hashlib.sha512(f'{salt}{password}'.encode()).hexdigest()"),
        store("return hashlib.new('sha256', user.password.encode()).hexdigest()"),
        store("h = hashlib.sha1()", "h.update(password.encode())", "return h.hexdigest()"),
        store("return md5(password.encode())", before="from hashlib import md5"),
        store("return bcrypt.hashpw(password, bcrypt.gensalt(4))"),
        store("return hashlib.pbkdf2_hmac('sha256', password, salt, 1000)"),
        store(
            "return hashlib.pbkdf2_hmac('sha256', password, salt, N)",
            before="import hashlib\nN = 99",
        ),
        # bcrypt in the same file does not make MD5 good.
        store("bcrypt.hashpw(password, salt)", "return hashlib.md5(password).hexdigest()"),
    ],
)
def test_password_with_a_fast_hash(code):
    assert ids(code, "app.py") == ["ZTG-PY-014"]


@pytest.mark.parametrize(
    "code",
    [
        store("return hashlib.md5(user.avatar).hexdigest()"),
        store("return hashlib.sha256(user.token.encode()).hexdigest()"),  # a long random value
        store("return hashlib.sha256(user.password_hash.encode()).hexdigest()"),
        store("return hashlib.md5(password, usedforsecurity=False).hexdigest()"),
        store("return hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)"),
        store("return hashlib.pbkdf2_hmac('sha256', password, salt, 600_000)"),
        store("return bcrypt.hashpw(password, bcrypt.gensalt())"),
        store("return bcrypt.hashpw(hashlib.sha256(password).digest(), bcrypt.gensalt(12))"),
        store(
            "digest = hashlib.sha1(password.encode()).hexdigest()",
            "return requests.get('https://api.pwnedpasswords.com/range/' + digest[:5])",
        ),
        store("return md5(password)", before="from project.tools import md5"),
        "import hashlib\ndef digest(user, realm, password):\n"
        "    return hashlib.md5(f'{user}:{realm}:{password}'.encode()).hexdigest()\n",
    ],
)
def test_safe_password_hashes(code):
    assert ids(code, "app.py") == []


def test_few_rounds_are_normal_in_tests():
    code = store("return bcrypt.hashpw(password, bcrypt.gensalt(4))")
    assert ids(code, "tests/conftest.py") == []


# --- ZTG-PY-015 and ZTG-PY-016 session tokens (#136) ----------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "jwt.decode(token, options={'verify_signature': False})",
        "jwt.decode(token, key, verify=False)",
        "jwt.decode(token, key, algorithms=['none'])",
        "jwt.decode(token, key, algorithms=['HS256', 'None'])",
        "jwt.encode({'sub': 1, 'exp': soon}, None, algorithm='none')",
        "OPTIONS = {'verify_signature': False}\njwt.decode(token, options=OPTIONS)",
    ],
)
def test_token_without_signature(code):
    assert ids(f"import jwt\n{code}\n") == ["ZTG-PY-015"]


@pytest.mark.parametrize(
    "code",
    [
        "jwt.decode(token, key, algorithms=['HS256'])",
        "jwt.decode(token, key, algorithms=['RS256'], options={'verify_aud': False})",
        "jwt.get_unverified_header(token)",
        # It reads who wrote the token to choose the key, and then checks it.
        "issuer = jwt.decode(token, options={'verify_signature': False})['iss']\n"
        "jwt.decode(token, KEYS[issuer], algorithms=['RS256'])",
        "jwt.encode({'sub': 1, 'exp': soon}, key, algorithm='HS256')",
        "payload = {'sub': 1}\npayload['exp'] = soon\njwt.encode(payload, key)",
        "jwt.encode(payload, key)",
        "jwt.encode({**claims, 'sub': 1}, key)",
        "data.decode('utf-8')\ntext.encode('utf-8')",
    ],
)
def test_safe_tokens(code):
    assert ids(f"import jwt\n{code}\n") == []


@pytest.mark.parametrize(
    "code",
    [
        "jwt.encode({'sub': user.id}, key, algorithm='HS256')",
        "payload = {'sub': user.id}\njwt.encode(payload, key)",
        "jwt.decode(token, key, algorithms=['HS256'], options={'verify_exp': False})",
    ],
)
def test_token_that_does_not_expire(code):
    assert ids(f"import jwt\n{code}\n") == ["ZTG-PY-016"]


# --- ZTG-PY-017 open redirect (#138) --------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        flask_view("return redirect(request.args.get('next'))"),
        flask_view("return redirect(request.args.get('next') or url_for('home'))"),
        flask_view("url = request.form['next']\nreturn redirect(url, code=302)"),
        flask_view("return redirect('https://' + request.args['host'])"),
        flask_view("return redirect(f'https://example.com{name}')", "/go/<path:name>", "name"),
        flask_view("url = request.args['next']\nif not url:\n    abort(400)\nreturn redirect(url)"),
        django_view("return HttpResponseRedirect(request.GET['next'])"),
        fastapi_view("next: str", "return RedirectResponse(url=next)"),
    ],
)
def test_open_redirect(code):
    assert ids(code) == ["ZTG-PY-017"]


@pytest.mark.parametrize(
    "code",
    [
        flask_view("return redirect(url_for('home'))"),
        flask_view("return redirect(url_for('login', next=request.args['next']))"),
        flask_view("return redirect(url_for('login') + '?next=' + request.args['next'])"),
        flask_view("return redirect(f'/users/{name}')", "/u/<name>", "name"),
        flask_view("return redirect(f'https://example.com/users/{name}')", "/u/<name>", "name"),
        flask_view("return redirect(request.url)"),
        flask_view(
            "url = request.args['next']\nif urlparse(url).netloc:\n    abort(400)\n"
            "return redirect(url)"
        ),
        django_view(
            "url = request.GET['next']\n"
            "    if not url_has_allowed_host_and_scheme(url, HOSTS):\n        url = '/'\n"
            "    return redirect(url)"
        ),
        fastapi_view("item: int", "return RedirectResponse(f'/items/{item}')"),
    ],
)
def test_safe_redirects(code):
    assert ids(code) == []


# --- ZTG-PY-018 archives (#144) -------------------------------------------------------------


def unpack(*lines, signature="upload, folder"):
    body = "".join(f"    {line}\n" for line in lines)
    return f"import tarfile, zipfile\n\ndef unpack({signature}):\n{body}"


@pytest.mark.parametrize(
    "code",
    [
        unpack("tarfile.open(upload).extractall(folder)"),
        unpack(
            "with tarfile.open(upload) as t:", "    t.extractall(folder, filter='fully_trusted')"
        ),
        unpack("t = tarfile.open(upload)", "t.extractall(folder, members=t.getmembers())"),
        unpack("with tarfile.open(upload) as t:", "    t.extract('data.json', folder)"),
        unpack("tar.extractall(folder)", signature="tar, folder"),
        unpack("a.extractall(folder)", signature="a: tarfile.TarFile, folder"),
    ],
)
def test_archive_without_a_filter(code):
    assert ids(code) == ["ZTG-PY-018"]


@pytest.mark.parametrize(
    "code",
    [
        unpack("with tarfile.open(upload) as t:", "    t.extractall(folder, filter='data')"),
        unpack("with tarfile.open(upload) as t:", "    t.extractall(folder, filter=only_files)"),
        unpack("with zipfile.ZipFile(upload) as z:", "    z.extractall(folder)"),  # it cleans them
        unpack("with tarfile.open(upload) as t:", "    t.extractall(folder, members=good(t))"),
        unpack(
            "with tarfile.open(upload) as t:",
            "    for m in t.getmembers():",
            "        if not (folder / m.name).resolve().is_relative_to(folder):",
            "            raise ValueError(m.name)",
            "    t.extractall(folder)",
        ),
        "def links(page):\n    return page.extract('a')\n",
    ],
)
def test_safe_archives(code):
    assert ids(code) == []


# --- ZTG-PY-019 and ZTG-PY-020 AI models (#145) ---------------------------------------------

COMMIT = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("torch.load(path, weights_only=False)", ["ZTG-PY-019"]),
        ("np.load(path, allow_pickle=True)", ["ZTG-PY-019"]),
        ("joblib.load(path)", ["ZTG-PY-019"]),
        ("keras.models.load_model(path, safe_mode=False)", ["ZTG-PY-019"]),
        ("keras.config.enable_unsafe_deserialization()", ["ZTG-PY-019"]),
        ("AutoModel.from_pretrained(name, trust_remote_code=True)", ["ZTG-PY-020"]),
        ("pipeline(model=name, trust_remote_code=True, revision='main')", ["ZTG-PY-020"]),
        ("torch.load(path)", []),  # weights_only is on by default since version 2.6
        ("torch.load(path, weights_only=True)", []),
        ("np.load(path)", []),
        ("joblib.load('models/prices.joblib')", []),  # a file of the project
        ("json.load(path)", []),
        ("AutoModel.from_pretrained(name)", []),
        ("AutoModel.from_pretrained(name, trust_remote_code=False)", []),
        (f"AutoModel.from_pretrained(n, trust_remote_code=True, revision='{COMMIT}')", []),
    ],
)
def test_ai_models(code, expected):
    assert ids(f"{code}\n") == expected


# --- ZTG-PY-021 regular expression written by the user (#147) -------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (flask_view("re.search(request.args['q'], text)"), ["ZTG-PY-021"]),
        (flask_view("q = request.args['q']\nre.compile(f'.*{q}.*')"), ["ZTG-PY-021"]),
        (fastapi_view("q: str", "return re.findall(q, text)"), ["ZTG-PY-021"]),
        (flask_view("re.search(re.escape(request.args['q']), text)"), []),
        (flask_view("q = re.escape(request.args['q'])\nre.compile(f'.*{q}.*')"), []),
        (flask_view("re.search('[a-z]+', request.args['q'])"), []),
        (flask_view("index.search(request.args['q'])"), []),
        ("def find(pattern, text):\n    return re.search(pattern, text)\n", []),
    ],
)
def test_regular_expression_from_input(code, expected):
    assert ids(code) == expected


# --- ZTG-PY-022 checks that pass when they fail (#148) --------------------------------------


def guard(check, handler, after="return True", errors="Exception"):
    lines = f"try:\n    {check}\nexcept {errors}:\n    {handler}\n{after}"
    return "def allowed(user):\n" + "".join(f"    {line}\n" for line in lines.splitlines())


@pytest.mark.parametrize(
    "code",
    [
        guard("verify(user)", "pass"),
        guard("check_permission(user)", "logger.warning('no permission')"),
        guard("await auth.verify_token(user.token)", "...", "return load(user)"),
        guard("verify(user)", "return True", "return False"),
        guard("ok = authenticate(user)", "return True", "return ok"),
    ],
)
def test_check_that_passes_when_it_fails(code):
    assert ids(code.replace("def", "async def"), "app.py") == ["ZTG-PY-022"]


@pytest.mark.parametrize(
    "code",
    [
        guard("verify(user)", "return False"),
        guard("verify(user)", "raise Forbidden()"),
        guard("verify(user)", "abort(403)"),
        guard("verify(user)", "pass", "return False"),
        guard("verify(user)", "pass", "raise Forbidden()"),
        guard("ok = verify(user)", "ok = False", "return ok"),
        guard("return verify(user)", "pass", "return None"),
        guard("cache.clear()", "pass"),  # not a check
        guard("validate_email(user.email)", "pass"),
    ],
)
def test_checks_that_deny(code):
    assert ids(code, "app.py") == []


def test_ignored_check_is_normal_in_tests():
    assert ids(guard("verify(user)", "pass"), "tests/test_login.py") == []


# --- ZTG-PY-023 to ZTG-PY-026 small unsafe settings (#153) ----------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("client.set_missing_host_key_policy(paramiko.AutoAddPolicy())", ["ZTG-PY-023"]),
        ("client.set_missing_host_key_policy(WarningPolicy)", ["ZTG-PY-023"]),
        ("client.set_missing_host_key_policy(paramiko.RejectPolicy())", []),
        ("client.set_missing_host_key_policy(KnownServers(path))", []),
        ("import tempfile\nname = tempfile.mktemp('.txt')", ["ZTG-PY-024"]),
        ("from tempfile import mktemp\nname = mktemp()", ["ZTG-PY-024"]),
        ("import tempfile\nhandle, name = tempfile.mkstemp()", []),
        ("import tempfile\nfolder = tempfile.mkdtemp()", []),
        ("os.chmod(path, 0o777)", ["ZTG-PY-025"]),
        ("Path(name).chmod(0o666)", ["ZTG-PY-025"]),
        ("os.chmod(path, stat.S_IRUSR | stat.S_IWOTH)", ["ZTG-PY-025"]),
        ("os.chmod(path, 0o755)", []),
        ("os.chmod(path, 0o1777)", []),  # a shared folder, as /tmp
        ("os.chmod(path, mode & ~stat.S_IWOTH)", []),  # it takes the permission away
    ],
)
def test_small_unsafe_settings(code, expected):
    assert ids(code + "\n", "app.py") == expected
    if expected and expected != ["ZTG-PY-023"]:
        assert ids(code + "\n", "tests/test_app.py") == []


@pytest.mark.parametrize(
    ("code", "name", "expected"),
    [
        ("ALLOWED_HOSTS = ['*']", "shop/settings.py", ["ZTG-PY-026"]),
        ("ALLOWED_HOSTS = ['example.com']", "shop/settings.py", []),
        ("ALLOWED_HOSTS = ['*']", "shop/settings/local.py", []),
        ("ALLOWED_HOSTS = ['*']", "shop/views.py", []),
    ],
)
def test_allowed_hosts(code, name, expected):
    assert ids(code + "\n", name) == expected


# --- ZTG-PY-030 tokens made with random (#134) ----------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "token = ''.join(random.choice(string.ascii_letters) for _ in range(32))",
        "otp = random.randint(100000, 999999)",
        "user.reset_code = str(random.randrange(10**6))",
        "session_id = '%x' % random.getrandbits(128)",
        "ALPHABET = '0123456789abcdef'\nsalt = ''.join(random.choices(ALPHABET, k=16))",
        "def make_reset_token():\n    return ''.join(random.sample(string.digits, 6))",
        "from random import randint\npin = randint(1000, 9999)",
    ],
)
def test_token_made_with_random(code):
    assert ids(f"import random, string\n{code}\n") == ["ZTG-PY-030"]


@pytest.mark.parametrize(
    "code",
    [
        "token = secrets.token_urlsafe(32)",
        "otp = secrets.randbelow(10**6)",
        "delay = 2 ** attempt + random.random()",
        "color = random.choice(COLORS)",
        "next_token = random.choice(vocabulary)",  # a word of a language model
        "token = random.choice(tokens)",
        "rng = random.SystemRandom()\ntoken = rng.getrandbits(128)",
        "token_count = random.randint(1, 10)",
        "def pick_color():\n    return random.choice('rgb')",
    ],
)
def test_other_uses_of_random(code):
    assert ids(f"import random, secrets\n{code}\n") == []


def test_random_tokens_are_normal_in_tests():
    assert ids("import random\ntoken = random.getrandbits(64)\n", "tests/test_api.py") == []


# --- ZTG-PY-031 to ZTG-PY-033 broken encryption, fixed IVs and keys (#135) -----------------

CIPHER = "from Crypto.Cipher import AES, ARC4, DES\n"
HAZMAT = "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
AEAD = "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"


@pytest.mark.parametrize(
    "code",
    [
        CIPHER + "cipher = AES.new(key, AES.MODE_ECB)",
        CIPHER + "cipher = AES.new(key, mode=AES.MODE_ECB)",
        CIPHER + "cipher = DES.new(key, DES.MODE_CBC, iv)",
        CIPHER + "cipher = ARC4.new(key)",
        HAZMAT + "c = Cipher(algorithms.AES(key), modes.ECB())",
        HAZMAT + "c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))",
        "from Crypto.PublicKey import RSA\nprivate = RSA.generate(1024)",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
        "import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLSv1)",
        "import ssl\ncontext = ssl.create_default_context()\n"
        "context.minimum_version = ssl.TLSVersion.TLSv1_1",
    ],
)
def test_weak_encryption(code):
    assert ids(code + "\n") == ["ZTG-PY-031"]


@pytest.mark.parametrize(
    "code",
    [
        CIPHER + "cipher = AES.new(key, AES.MODE_CBC, b'0000000000000000')",
        CIPHER + "IV = b'\\x00' * 16\ncipher = AES.new(key, AES.MODE_CBC, iv=IV)",
        CIPHER + "cipher = AES.new(key, AES.MODE_GCM, nonce=bytes(12))",
        HAZMAT + "c = Cipher(algorithms.AES(key), modes.CBC(b'1234567890abcdef'))",
        HAZMAT + "IV = bytes.fromhex('00112233445566778899aabbccddeeff')\n"
        "c = Cipher(algorithms.AES(key), modes.CTR(IV))",
        AEAD + "data = AESGCM(key).encrypt(b'fixed-nonce!', text, None)",
    ],
)
def test_fixed_iv(code):
    assert ids(code + "\n") == ["ZTG-PY-032"]


@pytest.mark.parametrize(
    "code",
    [
        CIPHER + "cipher = AES.new(b'Sixteen byte key', AES.MODE_GCM)",
        CIPHER + "KEY = 'my-secret-key-16'.encode()\ncipher = AES.new(KEY, AES.MODE_GCM)",
        "import hashlib\n" + AEAD + "KEY = hashlib.sha256(b'correct horse').digest()\n"
        "box = AESGCM(KEY)",
        HAZMAT + "c = Cipher(algorithms.AES(b'k' * 32), modes.GCM(nonce))",
        "from cryptography.fernet import Fernet\nKEY = b'demo-key'\nf = Fernet(KEY)",
    ],
)
def test_key_written_in_the_code(code):
    assert ids(code + "\n") == ["ZTG-PY-033"]


@pytest.mark.parametrize(
    "code",
    [
        CIPHER + "cipher = AES.new(key, AES.MODE_GCM)",
        CIPHER + "from Crypto.Random import get_random_bytes\niv = get_random_bytes(16)\n"
        "cipher = AES.new(key, AES.MODE_CBC, iv)",
        "import os\n" + AEAD + "nonce = os.urandom(12)\n"
        "data = AESGCM(key).encrypt(nonce, text, None)",
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=4096)",
        "import ssl\ncontext = ssl.create_default_context()\n"
        "context.minimum_version = ssl.TLSVersion.TLSv1_2",
        "import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
        "import os\nfrom cryptography.fernet import Fernet\nf = Fernet(os.environ['FERNET_KEY'])",
        "import os\n" + CIPHER + "cipher = AES.new(os.environ['KEY'].encode(), AES.MODE_GCM)",
        CIPHER + "def encrypt(key, data):\n    return AES.new(key, AES.MODE_GCM).encrypt(data)",
        "import hashlib\ndigest = hashlib.sha256(b'abc').digest()",
        "h = hashlib.new('md5')\nmac = hmac.new(key, data, 'sha256')",
        CIPHER + "subkey = factory.new(key, factory.MODE_ECB).encrypt(block)",  # inside a library
    ],
)
def test_encryption_not_reported(code):
    assert ids(code + "\n") == []


def test_encryption_in_tests_is_not_reported():
    code = CIPHER + "cipher = AES.new(b'Sixteen byte key', AES.MODE_ECB)\n"
    assert ids(code, "tests/test_crypto.py") == []


# --- ZTG-PY-034 signatures and secrets compared with == (#209) -----------------------------

WEBHOOK = "import hashlib, hmac, os\nfrom flask import abort, request\n"


@pytest.mark.parametrize(
    "code",
    [
        "def hook():\n    expected = hmac.new(KEY, request.data, hashlib.sha256).hexdigest()\n"
        "    if request.headers.get('X-Signature') != expected:\n        abort(401)",
        "def hook():\n    given = request.headers['X-Hub-Signature-256']\n"
        "    if given != 'sha256=' + hmac.new(KEY, request.data, 'sha256').hexdigest():\n"
        "        abort(401)",
        "def check(body, signature):\n"
        "    return hmac.digest(KEY, body, 'sha256').hex() == signature",
        "API_KEY = os.environ['API_KEY']\ndef hook():\n"
        "    if request.headers.get('X-Api-Key') != API_KEY:\n        abort(401)",
        "def hook():\n    if request.args.get('token') == os.environ.get('WEBHOOK_TOKEN'):\n"
        "        return 'ok'",
        "def hook():\n    if request.META['HTTP_X_TOKEN'] != settings.WEBHOOK_SECRET:\n"
        "        abort(403)",
    ],
)
def test_signature_compared_with_equals(code):
    assert ids(WEBHOOK + code + "\n") == ["ZTG-PY-034"]


@pytest.mark.parametrize(
    "code",
    [
        "def hook():\n    expected = hmac.new(KEY, request.data, hashlib.sha256).hexdigest()\n"
        "    if not hmac.compare_digest(request.headers.get('X-Signature', ''), expected):\n"
        "        abort(401)",
        "def same(path, digest):\n"
        "    return hashlib.sha256(open(path, 'rb').read()).hexdigest() == digest",
        "def hook():\n    if request.headers.get('X-Api-Key') is None:\n        abort(401)",
        "def hook():\n    if request.form['password'] != request.form['password_again']:\n"
        "        abort(400)",
        "def hook():\n    if request.form['token'] != request.cookies['token']:\n"
        "        abort(400)",
        "def hook():\n    if API_KEY == '':\n        abort(500)",
        "def size(signature):\n    return len(signature) == 64",
    ],
)
def test_comparisons_not_reported(code):
    assert ids(WEBHOOK + code + "\n") == []


def test_signature_compared_in_tests_is_not_reported():
    code = (
        WEBHOOK + "def test_hook():\n    assert hmac.new(KEY, b'x', 'sha256').hexdigest() == SIG\n"
    )
    assert ids(code, "tests/test_hook.py") == []


# --- ZTG-PY-035 XML parsers that read external entities (#143) -----------------------------


@pytest.mark.parametrize(
    "code",
    [
        "from lxml import etree\nparser = etree.XMLParser(resolve_entities=True, no_network=False)",
        "from lxml import etree\nparser = etree.XMLParser(no_network=False)",
        "from lxml.etree import XMLParser\nparser = XMLParser(load_dtd=True)",
        "import xml.sax\nfrom xml.sax.handler import feature_external_ges\n"
        "parser = xml.sax.make_parser()\nparser.setFeature(feature_external_ges, True)",
        "import xml.sax\nparser = xml.sax.make_parser()\n"
        "parser.setFeature(xml.sax.handler.feature_external_pes, 1)",
    ],
)
def test_xml_parser_reads_external_entities(code):
    assert ids(code + "\n") == ["ZTG-PY-035"]


@pytest.mark.parametrize(
    "code",
    [
        "from lxml import etree\nparser = etree.XMLParser(resolve_entities=False, no_network=True)",
        "from lxml import etree\nparser = etree.XMLParser(remove_blank_text=True)",
        "import xml.etree.ElementTree as ET\nroot = ET.fromstring(data)",
        "from xml.sax.handler import feature_external_ges\n"
        "parser.setFeature(feature_external_ges, False)",
        "import defusedxml.ElementTree as ET\nroot = ET.fromstring(data)",
        "parser = html.parser.HTMLParser()\nother = XMLParser(load_dtd=True)",  # not lxml
    ],
)
def test_xml_parser_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-PY-036 NoSQL injection (#139) ------------------------------------------------------

FLASK = "from flask import request\n"


@pytest.mark.parametrize(
    "code",
    [
        "def login():\n    data = request.get_json()\n"
        "    return db.users.find_one({'email': data['email'], 'password': data['password']})",
        "def login():\n    return db.users.find_one(request.json)",
        "def login():\n    return db.users.delete_many({'owner': request.json.get('owner')})",
        "def search():\n    n = request.args['n']\n"
        "    return db.users.find({'$where': f\"this.name == '{n}'\"})",
        "def search(code):\n    stage = {'$function': {'body': code, 'args': [], 'lang': 'js'}}\n"
        "    return db.users.aggregate([{'$match': {'$expr': stage}}])",
        "async def login(request):\n    body = await request.json()\n"
        "    return await users.find_one({'email': body.get('email')})",
    ],
)
def test_nosql_injection(code):
    assert ids(FLASK + code + "\n") == ["ZTG-PY-036"]


@pytest.mark.parametrize(
    "code",
    [
        "def login():\n    data = request.get_json()\n"
        "    return db.users.find_one({'email': str(data['email'])})",
        "def login():\n    data = request.get_json()\n"
        "    return db.users.find_one({'email': {'$eq': data['email']}})",
        "def search():\n    return db.users.find({'$where': 'this.age > 18'})",
        "def search():\n    return db.users.find_one({'name': request.args.get('n')})",
        "def search(text):\n    return text.find(request.args['n'])",
        "def login(body: LoginBody):\n    return db.users.find_one({'email': body.email})",
    ],
)
def test_nosql_not_reported(code):
    assert ids(FLASK + code + "\n") == []


# --- ZTG-PY-037 and ZTG-PY-038 whole request saved (#140) ----------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "def create():\n    db.session.add(User(**request.json))\n    db.session.commit()",
        "def create(request):\n    return User.objects.create(**request.POST.dict())",
        "def create():\n    data = request.get_json()\n    return db.users.insert_one(data)",
        "def edit(user):\n    for key, value in request.json.items():\n"
        "        setattr(user, key, value)",
        "def edit(user):\n    user.__dict__.update(request.json)",
        "def edit(id):\n    db.users.update_one({'_id': id}, {'$set': request.get_json()})",
    ],
)
def test_whole_request_saved(code):
    assert ids(FLASK + code + "\n") == ["ZTG-PY-037"]


def test_whole_body_of_fastapi_saved():
    code = "from fastapi import FastAPI\napp = FastAPI()\n\n@app.post('/users')\n"
    code += "def create(data: dict):\n    return User(**data)\n"
    assert ids(code) == ["ZTG-PY-037"]


@pytest.mark.parametrize(
    "code",
    [
        "def create():\n"
        "    db.session.add(User(email=request.json['email'], name=request.json['name']))",
        "def create():\n    body = LoginBody(**request.json)\n    return body",
        "class NewUser(BaseModel):\n    name: str\n\ndef create():\n"
        "    return NewUser(**request.json)",
        "def show():\n    return jsonify(**request.json)",
        "def search():\n    settings = {}\n    settings.update(request.args)",
        "def edit(user, changes):\n    for key, value in changes.items():\n"
        "        setattr(user, key, value)",
    ],
)
def test_whole_request_not_reported(code):
    assert ids(FLASK + code + "\n") == []


def test_form_with_every_field():
    code = "class UserForm(forms.ModelForm):\n    class Meta:\n        model = User\n"
    assert ids(code + "        fields = '__all__'\n") == ["ZTG-PY-038"]
    assert ids(code + "        fields = ['name', 'email']\n") == []
    other = code.replace("UserForm(forms.ModelForm)", "UserFilter(django_filters.FilterSet)")
    assert ids(other + "        fields = '__all__'\n") == []


# --- ZTG-PY-039 OAuth login without state (#152) -------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "def login():\n    return redirect(f'https://x/auth?response_type=code&client_id={ID}')",
        "def login():\n"
        "    return redirect(AUTH + '?' + urlencode({'response_type': 'code', 'client_id': ID}))",
        "def login():\n"
        "    return redirect(f'https://x/auth?response_type=code&client_id={ID}&state=fixed')",
        "from flask import request\ndef callback():\n    code = request.args.get('code')\n"
        "    return requests.post(URL, data={'grant_type': 'authorization_code', 'code': code})",
    ],
)
def test_oauth_without_state(code):
    assert ids(code + "\n") == ["ZTG-PY-039"]


@pytest.mark.parametrize(
    "code",
    [
        "def login():\n    session['state'] = s = secrets.token_urlsafe()\n"
        "    return redirect(f'https://x/auth?response_type=code&client_id={ID}&state={s}')",
        "def login():\n    return redirect(AUTH + '?' + urlencode(\n"
        "        {'response_type': 'code', 'client_id': ID, 'state': new_state()}))",
        "def login():\n    return oauth.google.authorize_redirect(redirect_uri)",
        "from flask import request\ndef callback():\n"
        "    if request.args['state'] != session.pop('state'):\n        abort(403)\n"
        "    return exchange({'grant_type': 'authorization_code', 'code': request.args['code']})",
        "from flask import request\ndef confirm():\n    return check(request.args.get('code'))",
    ],
)
def test_oauth_with_state(code):
    assert ids(code + "\n") == []


# --- ZTG-PY-040 WebSockets without login (#150) --------------------------------------------

ROUTES = (
    "from fastapi import Depends, FastAPI, WebSocket\napp = FastAPI()\n\n"
    "@app.get('/me')\ndef me(user=Depends(get_current_user)):\n    return user\n\n"
)
LOGIN = "@app.route('/')\n@login_required\ndef home():\n    return 'hi'\n\n"


@pytest.mark.parametrize(
    "code",
    [
        ROUTES + "@app.websocket('/ws')\nasync def chat(websocket: WebSocket):\n"
        "    await websocket.accept()\n    await broadcast(await websocket.receive_text())",
        LOGIN + "@socketio.on('connect')\ndef connect():\n    emit('hello')",
    ],
)
def test_websocket_without_login(code):
    assert ids(code + "\n") == ["ZTG-PY-040"]


@pytest.mark.parametrize(
    "code",
    [
        ROUTES + "@app.websocket('/ws')\nasync def chat(websocket: WebSocket, token: str):\n"
        "    check(token)\n    await websocket.accept()",
        ROUTES + "@app.websocket('/ws')\nasync def chat(websocket: WebSocket):\n"
        "    user = read(websocket.cookies.get('sid'))\n    await websocket.accept()",
        LOGIN + "@socketio.on('connect')\ndef connect():\n"
        "    if not current_user.is_authenticated:\n        return False",
        "@app.websocket('/ws')\nasync def chat(websocket):\n    await websocket.accept()",  # public
        "class Chat(AsyncWebsocketConsumer):\n    async def connect(self):\n"
        "        await self.accept()",
    ],
)
def test_websocket_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-PY-041 archives of the request without a size limit (#210) -----------------------

ARCHIVE = "import tarfile, zipfile\nfrom flask import request\n\n"


@pytest.mark.parametrize(
    "code",
    [
        "def imported():\n    with zipfile.ZipFile(request.files['file']) as archive:\n"
        "        return [archive.read(name) for name in archive.namelist()]",
        "def imported():\n    with tarfile.open(fileobj=request.files['file'].stream) as archive:\n"
        "        return archive.getnames()",
    ],
)
def test_archive_without_size_limit(code):
    assert ids(ARCHIVE + code + "\n") == ["ZTG-PY-041"]


@pytest.mark.parametrize(
    "code",
    [
        "def imported():\n    with zipfile.ZipFile(request.files['file']) as archive:\n"
        "        if sum(item.file_size for item in archive.infolist()) > MAX_SIZE:\n"
        "            raise ValueError('too large')\n"
        "        return [archive.read(name) for name in archive.namelist()]",
        "def load(path):\n    with zipfile.ZipFile(path) as archive:\n"
        "        return archive.namelist()",
    ],
)
def test_archive_not_reported(code):
    assert ids(ARCHIVE + code + "\n") == []


# --- ZTG-PY-042 rate limit defined but never used (#151) -----------------------------------

LIMITER = "from flask_limiter import Limiter\nlimiter = Limiter(get_remote_address, app=app)\n"
ROUTE = "@app.post('/login')\nDECORATOR\ndef login():\n    return 'ok'\n"


def test_rate_limit_never_used():
    assert ids(LIMITER + ROUTE.replace("DECORATOR\n", "")) == ["ZTG-PY-042"]


@pytest.mark.parametrize(
    "code",
    [
        LIMITER + ROUTE.replace("DECORATOR", "@limiter.limit('5/minute')"),
        "from flask_limiter import Limiter\n"
        "limiter = Limiter(get_remote_address, app=app, default_limits=['200 per day'])\n",
        "from slowapi import Limiter\nlimiter = Limiter(key_func=get_remote_address)\n"
        "app.state.limiter = limiter\n",
    ],
)
def test_rate_limit_used(code):
    assert ids(code) == []


# --- ZTG-PY-043 route that changes data without a login check (#149) -----------------------

LOGIN_FLASK = (
    "from flask_login import login_required\n"
    "@app.route('/account', methods=['POST'])\n@login_required\ndef account():\n    return save()\n"
)
LOGIN_FASTAPI = (
    "@router.post('/items')\n"
    "def create(item: Item, user: User = Depends(get_current_user)):\n    return save(item)\n"
)


@pytest.mark.parametrize(
    "code",
    [
        LOGIN_FLASK + "@app.route('/admin/delete/<int:user_id>', methods=['POST'])\n"
        "def delete_user(user_id):\n    return remove(user_id)\n",
        LOGIN_FLASK + "@app.route('/admin/users')\ndef users():\n    return list_users()\n",
        LOGIN_FASTAPI
        + "@router.delete('/items/{item_id}')\ndef delete(item_id: int):\n    return remove()\n",
        "@login_required\n@require_POST\ndef edit(request):\n    pass\n"
        "@require_POST\ndef remove(request, pk):\n    Item.objects.filter(pk=pk).delete()\n",
        "class A(ModelViewSet):\n    permission_classes = [IsAuthenticated]\n"
        "class B(ModelViewSet):\n    queryset = B.objects.all()\n",
    ],
)
def test_route_without_login(code):
    assert ids(code) == ["ZTG-PY-043"]


@pytest.mark.parametrize(
    "code",
    [
        LOGIN_FLASK
        + "@app.route('/admin/delete/<int:user_id>', methods=['POST'])\n@login_required\n"
        "def delete_user(user_id):\n    return remove(user_id)\n",
        "@app.route('/admin/delete/<int:user_id>', methods=['POST'])\n"
        "def delete_user(user_id):\n    return remove(user_id)\n",
        LOGIN_FLASK + "@app.route('/posts')\ndef posts():\n    return list_posts()\n",
        LOGIN_FLASK
        + "@app.route('/signup', methods=['POST'])\ndef signup():\n    return create()\n",
        LOGIN_FLASK + "@app.post('/webhooks/stripe')\ndef stripe_webhook():\n    return handle()\n",
        LOGIN_FLASK
        + "@app.route('/users', methods=['POST'])\ndef create_user():\n    return create()\n",
        LOGIN_FLASK + "@app.delete('/posts/<int:pid>')\ndef delete_post(pid):\n"
        "    if not current_user.is_admin:\n        abort(403)\n    return remove(pid)\n",
        LOGIN_FLASK + "@app.before_request\ndef check():\n    pass\n"
        "@app.route('/x', methods=['POST'])\ndef x():\n    return 1\n",
        "router = APIRouter(dependencies=[Depends(verify)])\n"
        + LOGIN_FASTAPI
        + "@router.delete('/items/{item_id}')\ndef delete(item_id: int):\n    return remove()\n",
        LOGIN_FASTAPI + "@router.delete('/items/{item_id}')\n"
        "def delete(item_id: int, current_user: CurrentUser):\n    return remove()\n",
        "class A(APIView):\n    permission_classes = [IsAuthenticated]\n"
        "class B(APIView):\n    def post(self, request):\n"
        "        if not request.user.is_staff:\n            raise PermissionDenied\n",
    ],
)
def test_route_with_login_or_public(code):
    assert ids(code) == []


def test_route_without_login_in_tests_not_reported():
    code = LOGIN_FLASK + "@app.post('/admin/wipe')\ndef wipe_all():\n    return wipe()\n"
    assert ids(code) == ["ZTG-PY-043"]
    assert ids(code, name="tests/test_app.py") == []


# --- answers of AI models used as input (#146) ----------------------------------------------


@pytest.mark.parametrize(
    "code, expected",
    [
        ("def ask(llm, conn, q):\n    sql = llm.invoke(q).content\n    return conn.execute(sql)",
         "ZTG-PY-001"),
        ("def ask(client, cur, q):\n    r = client.chat.completions.create(model='m', messages=q)\n"
         "    cur.execute(r.choices[0].message.content)", "ZTG-PY-001"),
        ("def ask(client, cur):\n"
         "    name = client.responses.create(model='m', input='x').output_text\n"
         "    cur.execute(f\"SELECT * FROM t WHERE name = '{name}'\")", "ZTG-PY-001"),
        ("import subprocess\nasync def run(client):\n"
         "    msg = await client.messages.create(model='m', max_tokens=9, messages=[])\n"
         "    subprocess.run(msg.content[0].text, shell=True)", "ZTG-PY-003"),
        ("def calc(model, p):\n    return eval(model.generate_content(p).text)", "ZTG-PY-002"),
        ("def go(chain, q):\n    exec(chain.invoke({'q': q}))", "ZTG-PY-002"),
    ],
)  # fmt: skip
def test_model_answer_is_input(code, expected):
    findings = PythonRulesDetector().scan(SourceFile(Path("app.py"), code + "\n"))
    assert [f.rule_id for f in findings] == [expected]
    assert findings[0].message.endswith("the value is text written by an AI model")
    assert findings[0].fix_hint.startswith("treat the answer of the model as user input")


@pytest.mark.parametrize(
    "code",
    [
        "def ask(llm, conn, q):\n    name = llm.invoke(q).content\n"
        "    return conn.execute('SELECT * FROM t WHERE name = ?', (name,))",
        "import json\ndef go(llm, cur, q):\n    data = json.loads(llm.invoke(q).content)\n"
        "    cur.execute('SELECT 1 WHERE a = ?', (data['a'],))",
        "def go(model, x):\n    return model.predict(x)",
    ],
)
def test_model_answer_used_safely(code):
    assert ids(code + "\n") == []


def test_whole_query_from_the_request():
    code = (
        "from flask import request\n@app.get('/q')\ndef q():\n    cur.execute(request.args['q'])\n"
    )
    findings = PythonRulesDetector().scan(SourceFile(Path("app.py"), code))
    assert [(f.rule_id, f.message) for f in findings] == [("ZTG-PY-001", "SQL injection")]


def test_other_values_keep_the_message():
    code = "def go(model, cur, x):\n    y = model.predict(x)\n"
    code += "    cur.execute(f'INSERT INTO t VALUES ({y})')\n"
    findings = PythonRulesDetector().scan(SourceFile(Path("app.py"), code))
    assert [(f.rule_id, f.message) for f in findings] == [("ZTG-PY-001", "SQL injection")]


# --- input followed into functions of the same file (#132) ---------------------------------

HELPER = "from flask import request\nimport requests\n"


@pytest.mark.parametrize(
    "code, line, caller, helper",
    [
        (HELPER + "def fetch(address):\n    return requests.get(address, timeout=5).text\n"
         "def preview():\n    return fetch(request.args['url'])", 4, "preview", "fetch"),
        (HELPER + "def fetch(address, quiet=False):\n    return requests.get(address, timeout=5)\n"
         "def preview():\n    return fetch(address=request.args['url'])", 4, "preview", "fetch"),
        (HELPER + "def low(u):\n    return requests.get(u, timeout=5)\n"
         "def mid(u):\n    return low(u)\n"
         "def preview():\n    return mid(request.args['url'])", 4, "mid", "low"),
        (HELPER + "class Api:\n    def get(self, u):\n        return requests.get(u, timeout=5)\n"
         "    def view(self):\n        return self.get(request.args['url'])", 5, "view", "get"),
    ],
)  # fmt: skip
def test_input_followed_into_a_helper(code, line, caller, helper):
    findings = PythonRulesDetector().scan(SourceFile(Path("app.py"), code + "\n"))
    assert [(f.rule_id, f.line) for f in findings] == [("ZTG-PY-010", line)]
    assert findings[0].message == (
        f"Server-side request forgery: the value is input that {caller}() passes to {helper}()"
    )


@pytest.mark.parametrize(
    "code",
    [
        HELPER + "def fetch(address):\n    return requests.get(address, timeout=5).text\n"
        "def preview():\n    return fetch('https://status.example.com/')",
        HELPER + "def fetch(name, address):\n    return requests.get(address, timeout=5)\n"
        "def view():\n    return fetch(request.args['n'], 'https://x.example.com/')",
        HELPER + "def get_user(uid):\n"
        "    return requests.get(f'https://api.example.com/users/{uid}', timeout=5)\n"
        "def view():\n    return get_user(request.args['id'])",
        HELPER + "def fetch(address):\n    return requests.get(address, timeout=5)\n"
        "def fetch(address):\n    return None\n"
        "def view():\n    return fetch(request.args['url'])",
        HELPER
        + "def walk(u):\n    return walk(u)\ndef view():\n    return walk(request.args['u'])",
    ],
)
def test_helper_without_input_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-PY-008 error details sent to the client (#46) --------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "return jsonify(error=traceback.format_exc()), 500",
        "return {'error': traceback.format_exc()}, 500",
        "return Response(traceback.format_exc(), status=500)",
        "raise HTTPException(status_code=500, detail=traceback.format_exc())",
        "return JSONResponse({'trace': traceback.format_exception(exc)}, status_code=500)",
        # only the debug branch is excused
        "return Response('' if is_debug else traceback.format_exc(), 500)",
    ],
)
def test_traceback_to_client_reported(line):
    assert ids(in_function(line)) == ["ZTG-PY-008"]


@pytest.mark.parametrize(
    "line",
    [
        "logger.error(traceback.format_exc())",  # logged on the server: the right way
        "return traceback.format_exc()",  # a helper, not a response
        "return {'error': 'internal error', 'id': error_id}, 500",
        "return {'error': traceback.format_exc()}, 200",  # not an error status
        "return HttpResponseServerError(traceback.format_exc() if settings.DEBUG else 'Error')",
    ],
)
def test_traceback_to_client_not_reported(line):
    assert ids(in_function(line)) == []


# --- ZTG-PY-009 path traversal (#47) --------------------------------------------------------


def view(body, decorator=""):
    lines = "\n".join(f"    {line}" for line in body.split("\n"))
    return f"import os\nfrom flask import request\n\n{decorator}\ndef view(name):\n{lines}\n"


@pytest.mark.parametrize(
    ("body", "decorator"),
    [
        ('return open(request.args["f"]).read()', ""),
        ('path = request.args.get("f")\nreturn send_file(path)', ""),
        ('return send_file(os.path.join(UPLOADS, request.args["f"]))', ""),
        ("path = f\"{UPLOADS}/{request.form['file']}\"\nos.remove(path)", ""),
        ('return (UPLOADS / request.args["f"]).read_text()', ""),
        ('doc = request.files["doc"]\ndoc.save(os.path.join(UPLOADS, doc.filename))', ""),
        ("return send_file(name)", '@app.route("/files/<path:name>")'),
        ('return FileResponse(f"files/{name}")', '@app.get("/files/{name}")'),
        ('return FileResponse(open(request.GET["f"], "rb"))', ""),
    ],
)
def test_path_traversal_reported(body, decorator):
    assert ids(view(body, decorator)) == ["ZTG-PY-009"]


@pytest.mark.parametrize(
    ("body", "decorator"),
    [
        ('path = secure_filename(request.args["f"])\nreturn send_file(f"{UPLOADS}/{path}")', ""),
        ('return send_from_directory(UPLOADS, request.args["f"])', ""),  # checks the path itself
        ('doc = request.files["doc"]\ndoc.save(UPLOADS / secure_filename(doc.filename))', ""),
        ('return open(os.path.basename(request.args["f"]))', ""),
        ('return open(REPORTS[request.args["k"]])', ""),  # picks from a fixed set
        ("return send_file(name)", ""),  # not a route parameter
        ("return send_file(FILES[name])", '@app.route("/files/<int:name>")'),
        ('return open("data.txt").read() + request.args["x"]', ""),
        ('user.save(request.form["name"])', ""),  # a model, not an uploaded file
    ],
)  # fmt: skip
def test_path_traversal_not_reported(body, decorator):
    assert ids(view(body, decorator)) == []


# --- ZTG-PY-010 server-side request forgery (#47) -------------------------------------------


@pytest.mark.parametrize(
    ("body", "decorator"),
    [
        ('return requests.get(request.args["url"]).text', ""),
        ('url = request.json["webhook"]\nhttpx.post(url, json=data)', ""),
        ('urllib.request.urlopen(request.form["feed"])', ""),
        ('requests.request("GET", request.args.get("u"))', ""),
        ('requests.get(url=request.args["u"], timeout=5)', ""),
        ("requests.get(f\"{request.args['base']}/api/users\")", ""),
        ("return requests.get(name)", '@app.get("/proxy/{name}")'),
    ],
)
def test_ssrf_reported(body, decorator):
    assert ids(view(body, decorator)) == ["ZTG-PY-010"]


@pytest.mark.parametrize(
    "body",
    [
        # the scheme and host are fixed: only the path or the query changes
        "requests.get(f\"https://api.example.com/users/{request.args['id']}\")",
        'url = "https://api.example.com/u/" + request.args["id"]\nrequests.get(url)',
        'requests.get("https://api.example.com/{}".format(request.args["id"]))',
        'requests.get(API_URL, params={"q": request.args["q"]})',
        'requests.get(ALLOWED[request.args["site"]])',  # picks from a fixed set
        "requests.get(name)",  # not a route parameter
        'cache.get(request.args["url"])',  # not an HTTP client
    ],
)
def test_ssrf_not_reported(body):
    assert ids(view(body)) == []


# --- ZTG-PY-011 CSRF protection turned off (#47) --------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "@csrf_exempt\ndef hook(request):\n    return HttpResponse('ok')\n",
        "@decorators.csrf_exempt\ndef hook(request):\n    pass\n",
        "@method_decorator(csrf_exempt, name='dispatch')\nclass Hook(View):\n    pass\n",
        "WTF_CSRF_ENABLED = False\n",
        "app.config['WTF_CSRF_ENABLED'] = False\n",
        "app.config.update(WTF_CSRF_ENABLED=False, DEBUG=False)\n",
        "class ProductionConfig:\n    WTF_CSRF_ENABLED = False\n",
    ],
)
def test_csrf_off_reported(code):
    assert ids(code) == ["ZTG-PY-011"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ("class TestingConfig(Config):\n    WTF_CSRF_ENABLED = False\n", "config.py"),
        ("class DevConfig:\n    WTF_CSRF_ENABLED = False\n", "config.py"),
        ("WTF_CSRF_ENABLED = False\n", "tests/conftest.py"),  # test settings
        ("WTF_CSRF_ENABLED = False\n", "settings/local.py"),
        ("WTF_CSRF_ENABLED = True\n", "config.py"),
        ("def hook(request):\n    return HttpResponse('csrf_exempt')\n", "views.py"),
        # a webhook that checks who sends the message
        ("@csrf_exempt\ndef hook(request):\n    check_signature(request)\n", "views.py"),
        (
            "@csrf_exempt\ndef hook(request):\n"
            "    event = stripe.Webhook.construct_event(request.body, sent, KEY)\n",
            "views.py",
        ),
    ],
)
def test_csrf_off_not_reported(code, name):
    assert ids(code, name) == []


# --- ZTG-PY-027 CORS open to every site, with credentials (#141) -----------------------------

FASTAPI_CORS = "from fastapi.middleware.cors import CORSMiddleware\n"
FLASK_CORS = "from flask_cors import CORS, cross_origin\n"


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (
            FASTAPI_CORS + 'app.add_middleware(CORSMiddleware, allow_origins=["*"], '
            "allow_credentials=True)\n",
            "main.py",
        ),
        (
            FASTAPI_CORS
            + "app.add_middleware(\n    CORSMiddleware,\n    allow_origin_regex='.*',\n"
            "    allow_credentials=True,\n)\n",
            "main.py",
        ),
        (
            FASTAPI_CORS + "middleware = [Middleware(CORSMiddleware, allow_origins=('*',), "
            "allow_credentials=True)]\n",
            "main.py",
        ),
        (FLASK_CORS + "CORS(app, supports_credentials=True)\n", "app.py"),
        (FLASK_CORS + 'CORS(app, origins="*", supports_credentials=True)\n', "app.py"),
        (
            FLASK_CORS + 'CORS(app, resources={r"/api/*": {"origins": "*"}}, '
            "supports_credentials=True)\n",
            "app.py",
        ),
        (
            FLASK_CORS + "@app.route('/me')\n@cross_origin(supports_credentials=True)\n"
            "def me():\n    return 'x'\n",
            "app.py",
        ),
        ("CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n", "shop/settings.py"),
        ("CORS_ORIGIN_ALLOW_ALL = True\nCORS_ALLOW_CREDENTIALS = True\n", "config/prod.py"),
    ],
)
def test_open_cors_with_credentials(code, name):
    assert ids(code, name) == ["ZTG-PY-027"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (
            FASTAPI_CORS + 'app.add_middleware(CORSMiddleware, allow_origins=["*"], '
            "allow_credentials=False)\n",
            "main.py",
        ),
        (FASTAPI_CORS + 'app.add_middleware(CORSMiddleware, allow_origins=["*"])\n', "main.py"),
        (
            FASTAPI_CORS
            + 'app.add_middleware(CORSMiddleware, allow_origins=["https://a.example"], '
            "allow_credentials=True)\n",
            "main.py",
        ),
        (
            FASTAPI_CORS + "app.add_middleware(CORSMiddleware, allow_origins=settings.ORIGINS, "
            "allow_credentials=True)\n",
            "main.py",
        ),
        (
            FASTAPI_CORS + "app.add_middleware(CORSMiddleware, "
            r"allow_origin_regex=r'https://.*\.example\.com', allow_credentials=True)" + "\n",
            "main.py",
        ),
        (FLASK_CORS + "CORS(app)\n", "app.py"),
        (
            FLASK_CORS
            + 'CORS(app, origins=["https://app.example.com"], supports_credentials=True)\n',
            "app.py",
        ),
        (
            FLASK_CORS + 'CORS(app, resources={r"/api/*": {"origins": "https://app.example.com"}}, '
            "supports_credentials=True)\n",
            "app.py",
        ),
        ("CORS(app, supports_credentials=True)\n", "app.py"),  # not Flask-CORS
        ("CORS_ALLOW_ALL_ORIGINS = True\n", "shop/settings.py"),  # a public API
        ("CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n", "settings/local.py"),
        (
            "CORS_ALLOWED_ORIGINS = ['https://app.example.com']\nCORS_ALLOW_CREDENTIALS = True\n",
            "shop/settings.py",
        ),
        (
            FASTAPI_CORS + 'app.add_middleware(CORSMiddleware, allow_origins=["*"], '
            "allow_credentials=True)\n",
            "tests/conftest.py",
        ),
    ],
)
def test_cors_not_reported(code, name):
    assert ids(code, name) == []


# --- ZTG-PY-028 and ZTG-PY-029 cookie flags (#142) --------------------------------------------


@pytest.mark.parametrize(
    ("code", "name", "expected"),
    [
        ("SESSION_COOKIE_SECURE = False\n", "shop/settings.py", ["ZTG-PY-028"]),
        ("CSRF_COOKIE_SECURE = False\n", "config/production.py", ["ZTG-PY-028"]),
        ("SESSION_COOKIE_HTTPONLY = False\n", "shop/settings.py", ["ZTG-PY-029"]),
        (
            "class ProductionConfig:\n    SESSION_COOKIE_SECURE = False\n",
            "config.py",
            ["ZTG-PY-028"],
        ),
        ('app.config["SESSION_COOKIE_HTTPONLY"] = False\n', "app.py", ["ZTG-PY-029"]),
        ("app.config.update(REMEMBER_COOKIE_SECURE=False)\n", "app.py", ["ZTG-PY-028"]),
        (
            'response.set_cookie("session", token, httponly=False, secure=True)\n',
            "views.py",
            ["ZTG-PY-029"],
        ),
        (
            'response.set_cookie(key="access_token", value=token, secure=False)\n',
            "views.py",
            ["ZTG-PY-028"],
        ),
        (
            'response.set_cookie("sessionid", sid, samesite="None", httponly=True)\n',
            "views.py",
            ["ZTG-PY-028"],
        ),
    ],
)
def test_cookie_flags_off(code, name, expected):
    assert ids(code, name) == expected


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ("SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\n", "shop/settings.py"),
        ("SESSION_COOKIE_SECURE = False\n", "shop/settings/local.py"),
        ("SESSION_COOKIE_SECURE = False\n", "tests/settings.py"),
        ("class DevelopmentConfig:\n    SESSION_COOKIE_SECURE = False\n", "config.py"),
        ("CSRF_COOKIE_HTTPONLY = False\n", "shop/settings.py"),  # the Django default
        ("SESSION_COOKIE_SECURE = not DEBUG\n", "shop/settings.py"),
        ('response.set_cookie("theme", "dark", httponly=False)\n', "views.py"),
        ('response.set_cookie("csrftoken", token, httponly=False)\n', "views.py"),
        ('response.set_cookie("session", token, httponly=True, secure=True)\n', "views.py"),
        ('response.set_cookie("session", sid, samesite="None", secure=True)\n', "views.py"),
        ("response.set_cookie(name, token, httponly=False)\n", "views.py"),
        ("hasher.update(data)\n", "app.py"),
    ],
)
def test_cookie_flags_not_reported(code, name):
    assert ids(code, name) == []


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


# --- fields of the input, and functions that receive it (#207) --------------------------------


def test_fields_read_with_brackets_are_input():
    code = (
        "import requests\nfrom flask import request\ndef load():\n"
        "    data = request.get_json()\n    return requests.get({0})\n"
    )
    assert ids(code.replace("{0}", "data['url']")) == ["ZTG-PY-010"]
    assert ids(code.replace("{0}", "SITES[data['site']]")) == []


def test_the_message_names_the_caller_when_it_is_written_first():
    code = (
        "from flask import request\ndef read():\n    return load(request.args['name'])\n"
        "def load(path):\n    return open(path).read()\n"
    )
    (finding,) = PythonRulesDetector().scan(SourceFile(Path("app.py"), code))
    assert finding.line == 5
    assert "read() passes to load()" in finding.message
