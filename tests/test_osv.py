"""Known vulnerabilities in pinned dependencies (issue #48). OSV is never reached: the
answers are mocked (see conftest.py)."""

import io
import json
import time
import urllib.error
from pathlib import Path

import pytest

from conftest import FakeOsv
from zero_token_guard.config import parse_config
from zero_token_guard.detectors import SourceFile, VulnerabilitiesDetector, default_detectors
from zero_token_guard.detectors.packages import osv
from zero_token_guard.detectors.packages.osv import (
    CACHE_TTL,
    OSV_URL,
    OsvDatabase,
    VulnerabilityCache,
    parse_answer,
    pinned_dependencies,
)
from zero_token_guard.hook import main

NOW = 1_800_000_000.0
JINJA = ("pypi", "jinja2", "2.10")
LODASH = ("npm", "lodash", "4.17.15")
IDS = ("GHSA-462w-v97r-4m45", "PYSEC-2019-217")


def detector(answers=None, tmp_path=None, clock=lambda: NOW, **kwargs):
    database = FakeOsv(answers)
    cache = VulnerabilityCache(tmp_path / "vulnerabilities.json" if tmp_path else None)
    return VulnerabilitiesDetector(database=database, cache=cache, clock=clock, **kwargs), database


def pins(text, name="requirements.txt"):
    return [(p.name, p.version, p.line) for p in pinned_dependencies(SourceFile(Path(name), text))]


def scan(det, text, name="requirements.txt"):
    return det.scan(SourceFile(Path(name), text))


def test_enabled_by_default():
    assert any(isinstance(d, VulnerabilitiesDetector) for d in default_detectors())
    assert VulnerabilitiesDetector().handles(Path("requirements-dev.txt"))
    assert VulnerabilitiesDetector().handles(Path("app.py"))  # # /// script (#172)
    assert not VulnerabilitiesDetector().handles(Path("app.js"))


# --- which versions are looked up -------------------------------------------------------------


def test_requirements_pins():
    text = "\n".join(
        [
            "Jinja2==2.10",  # 1: normalized like PyPI does
            "requests[socks] === 2.19.0 ; python_version >= '3.8'",  # 2: extras and marker
            "flask==1.0  # web",  # 3: comment
            "urllib3==1.24.1 \\",  # 4: pip-compile output, the hashes follow
            "    --hash=sha256:0123456789abcdef",  # 5
            "django>=4.2",  # range: the installed version depends on the day
            "numpy==1.*",  # wildcard
            "pandas>=1.0,==1.3.0",  # more than one specifier
            "-r requirements-dev.txt",
            "# pyyaml==5.3",
        ]
    )
    assert pins(text) == [
        ("jinja2", "2.10", 1),
        ("requests", "2.19.0", 2),
        ("flask", "1.0", 3),
        ("urllib3", "1.24.1", 4),
    ]


def test_pyproject_pins():
    text = """
[project]
dependencies = ["jinja2==2.10", "requests>=2.31"]

[project.optional-dependencies]
web = ["flask==1.0"]

[dependency-groups]
dev = ["pytest==7.0.0"]

[tool.poetry.dependencies]
python = "3.12"
urllib3 = "1.24.1"
pyyaml = { version = "==5.3" }
django = "^4.2"
"""
    assert [(n, v) for n, v, _ in pins(text, "pyproject.toml")] == [
        ("jinja2", "2.10"),
        ("flask", "1.0"),
        ("pytest", "7.0.0"),
        ("urllib3", "1.24.1"),
        ("pyyaml", "5.3"),
    ]
    assert pins(text, "pyproject.toml")[0][2] == 3  # the line that names it


def test_package_json_pins():
    data = {
        "dependencies": {
            "lodash": "4.17.15",
            "express": "^4.19.0",
            "minimist": "=1.2.0",
            "my-lodash": "npm:lodash@4.17.11",
            "local": "file:../local",
        },
        "devDependencies": {"left-pad": "v1.3.0", "next": "13.0.0-canary.1", "vue": "3.x"},
    }
    text = json.dumps(data, indent=2)
    assert [(n, v) for n, v, _ in pins(text, "package.json")] == [
        ("lodash", "4.17.15"),
        ("minimist", "1.2.0"),
        ("lodash", "4.17.11"),
        ("left-pad", "1.3.0"),
        ("next", "13.0.0-canary.1"),
    ]


@pytest.mark.parametrize(
    ("name", "text"),
    [("package.json", "{not json"), ("package.json", "[]"), ("pyproject.toml", "[project")],
)
def test_broken_files_have_no_pins(name, text):
    assert pins(text, name) == []


def test_a_version_pinned_twice_is_looked_up_once():
    det, database = detector({JINJA: IDS})
    found = scan(det, "jinja2==2.10\nJinja2==2.10\n")
    assert [f.line for f in found] == [1]
    assert database.asked == [[JINJA]]


# --- what is reported -------------------------------------------------------------------------


def test_a_vulnerable_version_is_reported():
    det, _ = detector({JINJA: IDS})
    [finding] = scan(det, "requests>=2.31\njinja2==2.10\n")
    assert (finding.rule_id, finding.line, finding.cwe) == ("ZTG-PKG-004", 2, "CWE-1395")
    assert finding.message == (
        "Dependency version has known vulnerabilities: pypi package jinja2 2.10 "
        "(GHSA-462w-v97r-4m45, PYSEC-2019-217)"
    )
    assert finding.fix_hint == (
        "upgrade jinja2 to a version without known vulnerabilities; "
        "see https://osv.dev/vulnerability/GHSA-462w-v97r-4m45"
    )


def test_many_advisories_are_counted():
    det, _ = detector({LODASH: tuple(f"GHSA-{n}" for n in range(5))})
    [finding] = scan(det, '{"dependencies": {"lodash": "4.17.15"}}', "package.json")
    assert finding.message.endswith("(GHSA-0, GHSA-1, GHSA-2, +2 more)")


def test_a_version_without_advisories_is_not_reported():
    det, database = detector({})
    assert scan(det, "jinja2==3.1.6\n") == []
    assert database.asked == [[("pypi", "jinja2", "3.1.6")]]


def test_ranges_alone_never_reach_the_network():
    det, database = detector({JINJA: IDS})
    assert scan(det, "jinja2>=2.10\nrequests\n") == []
    assert database.asked == []


# --- offline, slow or broken: always silent ---------------------------------------------------


class Offline:
    def query(self, keys):
        return None


class Broken:
    def query(self, keys):
        raise RuntimeError("boom")


class Slow:
    def query(self, keys):
        time.sleep(10)


@pytest.mark.parametrize("database", [Offline(), Broken()])
def test_no_answer_is_silent(database):
    det = VulnerabilitiesDetector(database=database, cache=VulnerabilityCache(None))
    assert scan(det, "jinja2==2.10\n") == []


def test_a_slow_database_is_abandoned_within_the_time_limit():
    det = VulnerabilitiesDetector(database=Slow(), cache=VulnerabilityCache(None), timeout=0.1)
    start = time.monotonic()
    assert scan(det, "jinja2==2.10\n") == []
    assert time.monotonic() - start < 2


def test_an_answer_without_the_asked_version_is_ignored(tmp_path):
    class Wrong:
        def query(self, keys):
            return {("pypi", "other", "1.0"): IDS}

    cache = VulnerabilityCache(tmp_path / "v.json")
    det = VulnerabilitiesDetector(database=Wrong(), cache=cache, clock=lambda: NOW)
    assert scan(det, "jinja2==2.10\n") == []
    assert cache.entries == {}


def test_at_most_max_queries_per_edit(monkeypatch):
    monkeypatch.setattr(osv, "MAX_QUERIES", 2)
    det, database = detector({})
    scan(det, "a==1\nb==1\nc==1\n")
    assert [len(keys) for keys in database.asked] == [2]


# --- cache ------------------------------------------------------------------------------------


def test_answers_are_cached(tmp_path):
    det, database = detector({JINJA: IDS}, tmp_path)
    assert len(scan(det, "jinja2==2.10\nflask==3.0.0\n")) == 1
    det2, database2 = detector({}, tmp_path)  # a new hook process, same cache file
    assert len(scan(det2, "jinja2==2.10\nflask==3.0.0\n")) == 1
    assert database2.asked == []
    saved = json.loads((tmp_path / "vulnerabilities.json").read_text(encoding="utf-8"))
    assert saved["versions"]["pypi:jinja2@2.10"] == {"ids": list(IDS), "checked": NOW}
    assert saved["versions"]["pypi:flask@3.0.0"]["ids"] == []


def test_old_cache_entries_are_asked_again(tmp_path):
    det, _ = detector({JINJA: IDS}, tmp_path)
    scan(det, "jinja2==2.10\n")
    later, database = detector({}, tmp_path, clock=lambda: NOW + CACHE_TTL + 1)
    assert scan(later, "jinja2==2.10\n") == []  # the new answer wins
    assert database.asked == [[JINJA]]


def test_failed_lookups_are_not_cached(tmp_path):
    cache = VulnerabilityCache(tmp_path / "v.json")
    det = VulnerabilitiesDetector(database=Offline(), cache=cache, clock=lambda: NOW)
    scan(det, "jinja2==2.10\n")
    assert not (tmp_path / "v.json").exists()


@pytest.mark.parametrize("content", ["not json", "[]", '{"versions": {"pypi:jinja2@2.10": 1}}'])
def test_a_broken_cache_file_is_ignored(tmp_path, content):
    path = tmp_path / "v.json"
    path.write_text(content, encoding="utf-8")
    assert VulnerabilityCache(path).get(JINJA, NOW) is None


def test_the_cache_holds_no_code(tmp_path):
    det, _ = detector({JINJA: IDS}, tmp_path)
    scan(det, "# internal notes: billing service\njinja2==2.10\n")
    saved = (tmp_path / "vulnerabilities.json").read_text(encoding="utf-8")
    assert "billing" not in saved and "requirements" not in saved


# --- the HTTP client (urlopen is replaced; nothing leaves the machine) ------------------------


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_http_client_sends_only_ecosystem_name_and_version(monkeypatch):
    seen = []

    def fake_urlopen(request, timeout):
        seen.append((request, timeout))
        answer = {"results": [{"vulns": [{"id": "GHSA-1", "modified": "x"}]}, {}]}
        return FakeResponse(json.dumps(answer).encode())

    monkeypatch.setattr(osv.urllib.request, "urlopen", fake_urlopen)
    answer = OsvDatabase(timeout=1.5).query([JINJA, LODASH])
    assert answer == {JINJA: ("GHSA-1",), LODASH: ()}
    [(request, timeout)] = seen
    assert (request.full_url, request.get_method(), timeout) == (OSV_URL, "POST", 1.5)
    assert json.loads(request.data) == {
        "queries": [
            {"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "2.10"},
            {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.15"},
        ]
    }
    assert dict(request.header_items()) == {
        "Content-type": "application/json",
        "User-agent": f"zero-token-guard/{osv.__version__}",
    }


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.HTTPError("u", 503, "Unavailable", None, None),
        urllib.error.URLError("offline"),
        TimeoutError(),
    ],
)
def test_http_client_errors(monkeypatch, error):
    def fake_urlopen(request, timeout):
        raise error

    monkeypatch.setattr(osv.urllib.request, "urlopen", fake_urlopen)
    assert OsvDatabase().query([JINJA]) is None


@pytest.mark.parametrize("body", [b"not json", b"x" * 50])
def test_unreadable_answers(monkeypatch, body):
    monkeypatch.setattr(osv, "MAX_RESPONSE_BYTES", 20)
    monkeypatch.setattr(osv.urllib.request, "urlopen", lambda r, timeout: FakeResponse(body))
    assert OsvDatabase().query([JINJA]) is None


@pytest.mark.parametrize(
    "data",
    [None, [], {"results": "x"}, {"results": []}, {"results": [{}, {}]}],
)
def test_answers_that_do_not_match_the_question(data):
    assert parse_answer([JINJA], data) is None


def test_odd_entries_in_an_answer_are_skipped():
    data = {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": ""}, {"id": 3}, "x", {}]}]}
    assert parse_answer([JINJA], data) == {JINJA: ("GHSA-1",)}


# --- through the hook -------------------------------------------------------------------------


def test_the_hook_reports_a_vulnerable_version(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text("requests>=2.31\njinja2==2.10\n", encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == 2
    assert stderr.getvalue().decode().splitlines()[1] == (
        "requirements.txt:2  ZTG-PKG-004 Dependency version has known vulnerabilities "
        "(CWE-1395)  upgrade jinja2 to a version without known vulnerabilities; "
        "see https://osv.dev/vulnerability/GHSA-462w-v97r-4m45"
    )


def test_the_detector_can_be_turned_off():
    config = parse_config({"detectors": {"vulnerabilities": False}})
    assert all(d.name != "vulnerabilities" for d in config.detectors())
