"""Data sent without encryption (#212)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, PythonRulesDetector, SourceFile
from zero_token_guard.detectors.common.addresses import is_plain_http
from zero_token_guard.detectors.common.names import is_sent_secret

SECRET = "ZTG-PY-046"
PLAIN = "ZTG-PY-047"


def python(code, name="client.py"):
    found = PythonRulesDetector().scan(SourceFile(Path(name), code))
    return [f.rule_id for f in found if f.rule_id != "ZTG-PY-052"]  # no `timeout`


def js(code, name="client.js"):
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path(name), code))]


# --- addresses and names ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    ["http://api.example.com", "HTTP://api.example.com:8080/x", "http://u:p@a.example.com/",
     "http://8.8.8.8/x", "http://api.example.com?x=1"],
)  # fmt: skip
def test_addresses_on_the_internet(address):
    assert is_plain_http(address)


@pytest.mark.parametrize(
    "address",
    ["https://api.example.com", "http://localhost:3000", "http://127.0.0.1/x", "http://[::1]/",
     "http://10.0.0.5", "http://192.168.1.10/login", "http://172.17.0.1", "http://api:8000/x",
     "http://host.docker.internal", "http://printer.local", "http://app.localhost",
     "http://api.default.svc", "http://169.254.169.254/latest", "http://", "http://{host}/x",
     "http://www.w3.org/2000/svg", "http://schemas.xmlsoap.org/soap", "/login", ""],
)  # fmt: skip
def test_addresses_that_stay_inside_or_are_encrypted(address):
    assert not is_plain_http(address)


def test_names_of_fields_that_nobody_else_may_read():
    for name in ("password", "Authorization", "X-API-Key", "access_token", "apiKey"):
        assert is_sent_secret(name), name
    for name in (
        "page_token",
        "nextPageToken",
        "cancelToken",
        "csrf_token",
        "max_tokens",
        "author",
    ):
        assert not is_sent_secret(name), name


# --- Python -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "requests.post('http://a.example.com', data={'password': p})",
        "requests.post('http://a.example.com', {'user': {'password': p}})",
        "requests.get('http://a.example.com', headers={'Authorization': h})",
        "requests.get('http://a.example.com', auth=(u, p))",
        "requests.get('http://u:p@a.example.com/x')",
        "requests.get(f'http://a.example.com/x?key={api_key}')",
        "httpx.post('http://a.example.com', content=json.dumps({'token': t}))",
        "httpx.post(url='http://a.example.com', json=dict(password=p))",
        "API = 'http://a.example.com'\nrequests.post(API + '/login', json={'password': p})",
        "API = 'http://a.example.com'\ndef f(p):\n"
        "    h = {'X-API-Key': p}\n    return requests.get(f'{API}/me', headers=h)",
    ],
)
def test_python_secret_in_a_request(code):
    assert python(f"import httpx, json, requests\n{code}\n") == [SECRET]


@pytest.mark.parametrize(
    "code",
    [
        "requests.get('http://a.example.com/rate')",
        "requests.get('http://a.example.com/list', params={'page_token': t})",
        "requests.get('http://a.example.com/list', auth=None)",
        "requests.post('http://a.example.com', json={'size': len(password)})",
    ],
)
def test_python_request_without_a_secret_is_medium(code):
    assert python(f"import requests\n{code}\n") == [PLAIN]


@pytest.mark.parametrize(
    "code",
    [
        "requests.post('https://a.example.com', data={'password': p})",
        "requests.post('http://localhost:8000/login', data={'password': p})",
        "requests.post('http://auth:8000/login', data={'password': p})",
        "requests.post(f'http://{host}/login', data={'password': p})",
        "requests.post(url, data={'password': p})",
        "cache.get('http://a.example.com', {'password': p})",
        "SVG = 'http://www.w3.org/2000/svg'",
    ],
)
def test_python_requests_not_reported(code):
    assert python(f"import requests\n{code}\n") == []


def test_python_tests_are_not_reported():
    code = "import requests\nrequests.post('http://a.example.com', data={'password': p})\n"
    assert python(code, "tests/test_api.py") == []


@pytest.mark.parametrize(
    "code",
    [
        "def f():\n    s = smtplib.SMTP(HOST, 587)\n    s.login(user, password)\n",
        "def f():\n    s = smtplib.SMTP(host='a.example.com')\n    s.login(user=u, password=p)\n",
        "class M:\n  def a(self):\n    self.s = smtplib.SMTP(HOST)\n"
        "  def b(self):\n    self.s.login(u, p)\n",
        "ftplib.FTP('a.example.com', user, password)",
        "ftplib.FTP('a.example.com', user, passwd=password)",
        "def f():\n    with ftplib.FTP('a.example.com') as s:\n        s.login(user, password)\n",
        "def f():\n    s = ftplib.FTP('a.example.com')\n    s.login(user=u, passwd=p)\n",
        "telnetlib.Telnet('a.example.com')",
    ],
)
def test_python_servers_that_get_the_password(code):
    assert python(f"import ftplib, smtplib, telnetlib\n{code}\n") == [SECRET]


@pytest.mark.parametrize(
    "code",
    [
        "def f():\n    s = smtplib.SMTP(HOST)\n    s.starttls()\n    s.login(u, p)\n",
        "def f():\n    s = smtplib.SMTP(HOST)\n    if TLS:\n        s.starttls()\n"
        "    s.login(u, p)\n",
        "def f():\n    s = smtplib.SMTP_SSL(HOST)\n    s.login(u, p)\n",
        "def f():\n    s = smtplib.SMTP('localhost')\n    s.login(u, p)\n",
        "def f():\n    s = smtplib.SMTP('mailhog', 1025)\n    s.login(u, p)\n",
        "def f():\n    s = smtplib.SMTP(HOST)\n    s.send_message(m)\n",
        "def f():\n    s = ftplib.FTP('a.example.com')\n    s.login()\n",
        "def f():\n    s = ftplib.FTP('a.example.com')\n    s.login('anonymous', MAIL)\n",
        "def f():\n    s = ftplib.FTP_TLS('a.example.com')\n    s.login(u, p)\n",
        "ftplib.FTP('a.example.com')",
        "def f():\n    s = ftplib.FTP()\n    s.connect(host)\n    s.login(u, p)\n",
        "telnetlib.Telnet('192.168.1.1')",
        "def f():\n    api.login(u, p)\n",
    ],
)
def test_python_servers_not_reported(code):
    assert python(f"import ftplib, smtplib, telnetlib\n{code}\n") == []


# --- JavaScript -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "fetch('http://a.example.com', { body: JSON.stringify({ user, password }) });",
        "fetch('http://a.example.com', { headers: { 'Authorization': h } });",
        "fetch('http://a.example.com', { headers: { Authorization: `Bearer ${t}` } });",
        "fetch(`http://a.example.com/x?key=${apiKey}`);",
        "fetch('http://u:p@a.example.com/x');",
        "axios.post('http://a.example.com/login', { user, password: form.value });",
        "const API: string = 'http://a.example.com';\nfetch(`${API}/me`, { body: user.password });",
        "const headers = { 'x-api-key': k };\naxios.get('http://a.example.com', { headers });",
    ],
)
def test_js_secret_in_a_request(code):
    assert js(code, "client.ts") == ["ZTG-JS-048"]


@pytest.mark.parametrize(
    "code",
    [
        "fetch('http://a.example.com/rate');",
        "axios.get('http://a.example.com/list', { cancelToken: source.token });",
        "fetch('http://a.example.com', { body: password.length });",
        "const API = 'http://a.example.com';\nfetch(API);",
    ],
)
def test_js_request_without_a_secret_is_medium(code):
    assert js(code) == ["ZTG-JS-049"]


@pytest.mark.parametrize(
    "code",
    [
        "fetch('https://a.example.com', { body: password });",
        "fetch('http://localhost:3000/login', { body: password });",
        "fetch(`http://${host}/login`, { body: password });",
        "fetch(`http://${name}.example.com/login`, { body: password });",
        "const API = dev ? 'http://a.example.com' : B;\nfetch(API, { body: password });",
        "// fetch('http://a.example.com', { body: password })",
        "document.createElementNS('http://www.w3.org/2000/svg', 'svg');",
    ],
)
def test_js_requests_not_reported(code):
    assert js(code) == []
