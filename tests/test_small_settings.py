"""Small options that leave a program open, waiting, or with sessions in its log (#214)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, PythonRulesDetector, SourceFile

FLASK = "from flask import Flask, request\nimport logging, requests\napp = Flask(__name__)\n"


def python(code, name="main.py"):
    return [f.rule_id for f in PythonRulesDetector().scan(SourceFile(Path(name), FLASK + code))]


def js(code, name="server.js"):
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path(name), code))]


# --- the headers and cookies of the request in a log --------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "console.log('request', req.headers);",
        "console.log(req.headers, req.body);",
        "logger.info({ path: req.path, headers: req.headers });",
        "console.log(JSON.stringify(req.headers));",
        "console.log(JSON.stringify({ h: request.headers }, null, 2));",
        "console.log(`cookies: ${req.cookies}`);",
        "console.log('h ' + req.headers);",
    ],
)
def test_js_whole_headers_in_a_log(code):
    assert js(code) == ["ZTG-JS-006"]


@pytest.mark.parametrize(
    "code",
    [
        "console.log(req.method, req.path);",
        "console.log(req.headers['user-agent'], req.headers.host);",
        "console.log(`host ${req.headers.host}`);",
        "console.log(Object.keys(req.headers), mask(req.headers));",
        "console.log(req.headers.length, res.headers);",
        "send(req.headers);",
    ],
)
def test_js_other_parts_of_the_request_in_a_log(code):
    assert js(code) == []


def test_headers_in_the_log_of_an_example():
    assert js("console.log(req.headers);", "examples/server.js") == []
    assert python("logging.info(request.headers)\n", "examples/server.py") == []


@pytest.mark.parametrize(
    "value",
    ["request.headers", "dict(request.headers)", "f'{request.cookies}'", "str(request.COOKIES)"],
)
def test_python_whole_headers_in_a_log(value):
    assert python(f"logging.info('request %s', {value})\n") == ["ZTG-PY-007"]


@pytest.mark.parametrize(
    "value",
    ["request.path", "request.headers.get('Host')", "request.headers['Host']",
     "list(request.headers)", "len(request.cookies)", "response.headers"],
)  # fmt: skip
def test_python_other_parts_of_the_request_in_a_log(value):
    assert python(f"logging.info('request %s', {value})\n") == []


# --- JavaScript options -------------------------------------------------------------------------


def test_introspection():
    code = "const server = new ApolloServer({ typeDefs, introspection: true });"
    assert js(code) == ["ZTG-JS-051"]
    assert js(code.replace("Server(", "Server<Context>("), "server.ts") == ["ZTG-JS-051"]
    assert js(code.replace("true", "process.env.NODE_ENV !== 'production'")) == []
    assert js(code.replace("ApolloServer", "Other")) == []
    assert js(code, "tests/server.js") == []


def test_source_maps():
    code = "module.exports = { productionBrowserSourceMaps: true };"
    assert js(code, "next.config.js") == ["ZTG-JS-052"]
    assert js(code.replace("true", "false"), "next.config.js") == []
    assert js(code.replace("true", "true && DEV"), "next.config.js") == []


# --- Python options -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "app.run(host='0.0.0.0', port=8000)",
        "app.run('0.0.0.0')",
        "app.run(host='::')",
        "call_command('runserver', '0.0.0.0:8000')",
    ],
)
def test_development_server_open(code):
    assert python(code + "\n") == ["ZTG-PY-051"]


@pytest.mark.parametrize(
    "code",
    [
        "app.run(host='127.0.0.1')",
        "app.run()",
        "app.run(host=HOST)",
        "uvicorn.run(app, host='0.0.0.0')",
        "call_command('runserver')",
        "call_command('migrate', '0.0.0.0')",
    ],
)
def test_development_server_not_reported(code):
    assert python(code + "\n") == []


def test_request_without_timeout():
    assert python("requests.get(URL).json()\n") == ["ZTG-PY-052"]
    for code in (
        "requests.get(URL, timeout=10)",
        "requests.get(URL, **options)",
        "httpx.get(URL)",
        "requests.Session()",
    ):
        assert python(code + "\n") == [], code
    assert python("requests.get(URL)\n", "tests/test_api.py") == []


@pytest.mark.parametrize(
    "message",
    [
        "'failed for ' + request.form['user']",
        "f'failed for {request.form[\"user\"]}'",
        "'failed for %s' % request.form['user']",
    ],
)
def test_text_of_the_request_in_a_log(message):
    assert python(f"def login():\n    logging.info({message})\n") == ["ZTG-PY-053"]


@pytest.mark.parametrize(
    "arguments",
    [
        "'failed for %r', request.form['user']",
        "f'failed for {user_id}'",
        "'failed for ' + clean(request.form['user'])",
    ],
)
def test_safe_text_in_a_log(arguments):
    assert python(f"def login():\n    logging.info({arguments})\n") == []
