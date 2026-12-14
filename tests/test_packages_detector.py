"""Hallucinated package detector (issue #17). No test uses the network (see conftest.py)."""

import io
import json
import time
import urllib.error
from pathlib import Path

import pytest

from conftest import DAY, FakeRegistry
from zero_token_guard.detectors import PackagesDetector, SourceFile, default_detectors
from zero_token_guard.detectors.packages import registry as pkg
from zero_token_guard.detectors.packages.dependencies import dependencies, normalize_pypi
from zero_token_guard.detectors.packages.registry import (
    HttpRegistry,
    PackageCache,
    PackageInfo,
    one_edit_apart,
    similar_popular,
)
from zero_token_guard.hook import main

NOW = 1_800_000_000.0
MISSING = PackageInfo(exists=False)
OLD = PackageInfo(True, first_release=NOW - 3 * 365 * DAY, releases=40)


def detector(answers=None, tmp_path=None, clock=lambda: NOW, **kwargs):
    registry = FakeRegistry(answers)
    cache = PackageCache(tmp_path / "packages.json" if tmp_path else None)
    return PackagesDetector(registry=registry, cache=cache, clock=clock, **kwargs), registry


def scan(det, text, name="requirements.txt"):
    return det.scan(SourceFile(Path(name), text))


def test_enabled_by_default():
    assert any(isinstance(d, PackagesDetector) for d in default_detectors())


@pytest.mark.parametrize(
    ("name", "handled"),
    [
        ("requirements.txt", True),
        ("requirements-dev.txt", True),
        ("requirements.in", True),
        ("pyproject.toml", True),
        ("package.json", True),
        ("Package.JSON", True),
        ("setup.py", True),
        ("setup.cfg", True),
        ("Pipfile", True),
        ("app.py", True),  # a script can declare its dependencies (# /// script)
        ("Cargo.toml", True),
        ("go.mod", True),
        ("Gemfile", True),
        ("composer.json", True),
        ("package-lock.json", False),
        ("README.md", False),
    ],
)
def test_runs_only_on_dependency_files(name, handled):
    assert PackagesDetector().handles(Path(name)) is handled


# --- reading dependency files ---------------------------------------------------------------


def deps(text, name):
    return [(d.ecosystem, d.name, d.line) for d in dependencies(SourceFile(Path(name), text))]


def test_requirements_file():
    text = (
        "# comment\n"
        "Django_REST.framework==3.15  # pinned\n"
        "uvicorn[standard]>=0.30; python_version >= '3.11'\n"
        "-r other.txt\n"
        "--index-url https://example.com/simple\n"
        "-e .\n"
        "./local\n"
        "pkg @ https://example.com/pkg.whl\n"
        "git+https://github.com/org/repo.git\n"
        "\n"
        "numpy\n"
    )
    assert deps(text, "requirements.txt") == [
        ("pypi", "django-rest-framework", 2),
        ("pypi", "uvicorn", 3),
        ("pypi", "numpy", 11),
    ]


def test_pyproject():
    text = (
        "[project]\n"
        'name = "app"\n'
        'dependencies = ["httpx>=0.27", "Flask_Login"]\n'
        "[project.optional-dependencies]\n"
        'db = ["sqlalchemy"]\n'
        "[dependency-groups]\n"
        'dev = ["pytest", {include-group = "lint"}]\n'
        "[tool.poetry.dependencies]\n"
        'python = "^3.11"\n'
        'pendulum = "^3"\n'
    )
    assert deps(text, "pyproject.toml") == [
        ("pypi", "httpx", 3),
        ("pypi", "flask-login", 3),
        ("pypi", "sqlalchemy", 5),
        ("pypi", "pytest", 7),
        ("pypi", "pendulum", 10),
    ]


def test_package_json():
    text = json.dumps(
        {
            "name": "web",
            "dependencies": {"react": "^18", "@scope/ui": "1.0.0", "alias": "npm:lodash@^4"},
            "devDependencies": {
                "local": "file:../local",
                "fork": "github:org/repo",
                "short": "org/repo",
                "tarball": "https://example.com/x.tgz",
                "ws": "workspace:*",
            },
        },
        indent=2,
    )
    found = deps(text, "package.json")
    assert [(e, n) for e, n, _ in found] == [
        ("npm", "react"),
        ("npm", "@scope/ui"),
        ("npm", "lodash"),
    ]
    assert found[0][2] == 4


@pytest.mark.parametrize("text", ["not toml [", "[project]\ndependencies = 3\n"])
def test_broken_files_are_skipped(text):
    assert deps(text, "pyproject.toml") == []
    assert deps(text, "package.json") == []


def test_normalize():
    assert normalize_pypi("Django_REST.framework") == "django-rest-framework"


# --- judging --------------------------------------------------------------------------------


def test_missing_package_is_reported_on_its_line():
    det, _ = detector({("pypi", "fastapi-auth-helper-pro"): MISSING})
    [finding] = scan(det, "fastapi\nfastapi-auth-helper-pro==1.0\n")
    assert (finding.rule_id, finding.line) == ("ZTG-PKG-001", 2)
    assert finding.message == "Package does not exist: pypi package fastapi-auth-helper-pro"


@pytest.mark.parametrize(
    ("info", "reported"),
    [
        (PackageInfo(True, NOW - 3 * DAY, releases=4), True),  # first release 3 days ago
        (PackageInfo(True, NOW - 100 * DAY, releases=1), True),  # single release, 3 months
        (PackageInfo(True, NOW - 100 * DAY, releases=3), False),
        (PackageInfo(True, NOW - 400 * DAY, releases=1), False),
        (PackageInfo(True, None, releases=1), False),  # unknown age: no claim
    ],
)
def test_very_new_package(info, reported):
    det, _ = detector({("pypi", "shiny-new-lib"): info})
    assert [f.rule_id for f in scan(det, "shiny-new-lib\n")] == (
        ["ZTG-PKG-002"] if reported else []
    )


def test_typo_of_a_popular_package_names_it_in_the_hint():
    det, _ = detector({("pypi", "reqeusts"): PackageInfo(True, NOW - 900 * DAY, releases=1)})
    [finding] = scan(det, "reqeusts\n")
    assert finding.rule_id == "ZTG-PKG-003"
    assert finding.fix_hint == "did you mean requests? check the spelling before installing it"


def test_established_package_with_a_similar_name_is_not_reported():
    det, _ = detector({("pypi", "pytest-cov2"): OLD})
    assert scan(det, "pytest-cov2\n") == []


def test_popular_packages_are_never_looked_up():
    det, registry = detector()
    assert scan(det, "requests\nnumpy\nDjango\n") == []
    assert registry.asked == []


@pytest.mark.parametrize(
    ("a", "b", "close"),
    [
        ("reqeusts", "requests", True),  # swap
        ("requets", "requests", True),  # deletion
        ("requestss", "requests", True),  # insertion
        ("requesta", "requests", True),  # substitution
        ("requests", "requests", False),
        ("rqeuests2", "requests", False),
    ],
)
def test_one_edit_apart(a, b, close):
    assert one_edit_apart(a, b) is close


def test_separator_tricks_count_as_typos():
    assert similar_popular("pypi", "python-dateutil") is None
    assert similar_popular("pypi", "pythondateutil") == "python-dateutil"
    assert similar_popular("npm", "react-dom") is None
    assert similar_popular("npm", "reactdom") == "react-dom"


# --- network failures, time limit and cache -------------------------------------------------


def test_offline_is_silent():
    class Offline:
        def lookup(self, ecosystem, name):
            return None

    det = PackagesDetector(registry=Offline(), cache=PackageCache(None))
    assert scan(det, "made-up-package-xyz\n") == []


def test_a_slow_registry_is_abandoned_within_the_time_limit():
    class Slow:
        def lookup(self, ecosystem, name):
            time.sleep(10)

    det = PackagesDetector(registry=Slow(), cache=PackageCache(None), timeout=0.1)
    start = time.monotonic()
    assert scan(det, "made-up-package-xyz\nanother-made-up-one\n") == []
    assert time.monotonic() - start < 2


def test_a_registry_that_raises_is_silent():
    class Broken:
        def lookup(self, ecosystem, name):
            raise RuntimeError("boom")

    assert scan(PackagesDetector(registry=Broken(), cache=PackageCache(None)), "x-y-z\n") == []


def test_answers_are_cached(tmp_path):
    answers = {("pypi", "made-up-package-xyz"): MISSING}
    det, registry = detector(answers, tmp_path)
    scan(det, "made-up-package-xyz\n")
    det2, registry2 = detector(answers, tmp_path)
    assert [f.rule_id for f in scan(det2, "made-up-package-xyz\n")] == ["ZTG-PKG-001"]
    assert (len(registry.asked), len(registry2.asked)) == (1, 0)
    saved = (tmp_path / "packages.json").read_text(encoding="utf-8")
    assert "made-up-package-xyz" in saved and "requirements" not in saved


def test_missing_answers_expire_after_a_day(tmp_path):
    answers = {("pypi", "made-up-package-xyz"): MISSING}
    scan(detector(answers, tmp_path)[0], "made-up-package-xyz\n")
    later, registry = detector(answers, tmp_path, clock=lambda: NOW + 2 * DAY)
    scan(later, "made-up-package-xyz\n")
    assert registry.asked == [("pypi", "made-up-package-xyz")]


def test_a_corrupted_cache_is_ignored(tmp_path):
    (tmp_path / "packages.json").write_text("{not json", encoding="utf-8")
    det, _ = detector({("pypi", "made-up-package-xyz"): MISSING}, tmp_path)
    assert [f.rule_id for f in scan(det, "made-up-package-xyz\n")] == ["ZTG-PKG-001"]


def test_lookups_per_edit_are_limited():
    det, registry = detector()
    scan(det, "".join(f"made-up-package-{n}\n" for n in range(60)))
    assert len(registry.asked) == pkg.MAX_LOOKUPS


# --- the HTTP client (urlopen is replaced; nothing leaves the machine) ----------------------


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_http_client_sends_only_the_package_name(monkeypatch):
    seen = []

    def fake_urlopen(request, timeout):
        seen.append((request.full_url, dict(request.header_items()), request.data, timeout))
        return FakeResponse(
            b'{"releases": {"1.0": [{"upload_time_iso_8601": "2020-01-02T00:00:00Z"}]}}'
        )

    monkeypatch.setattr(pkg.urllib.request, "urlopen", fake_urlopen)
    info = HttpRegistry(timeout=1.5).lookup("pypi", "some-lib")
    assert info == PackageInfo(True, first_release=1577923200.0, releases=1)
    [(url, headers, data, timeout)] = seen
    assert url == "https://pypi.org/pypi/some-lib/json"
    assert data is None and timeout == 1.5
    assert headers == {"User-agent": f"zero-token-guard/{pkg.__version__}"}


def test_http_client_npm_scoped_name(monkeypatch):
    seen = []

    def fake_urlopen(request, timeout):
        seen.append(request.full_url)
        body = {"time": {"created": "2021-05-01T10:00:00.000Z"}, "versions": {"1.0.0": {}}}
        return FakeResponse(json.dumps(body).encode())

    monkeypatch.setattr(pkg.urllib.request, "urlopen", fake_urlopen)
    info = HttpRegistry().lookup("npm", "@scope/ui")
    assert seen == ["https://registry.npmjs.org/@scope%2Fui"]
    assert (info.exists, info.releases) == (True, 1)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (urllib.error.HTTPError("u", 404, "Not Found", None, None), MISSING),
        (urllib.error.HTTPError("u", 503, "Unavailable", None, None), None),
        (urllib.error.URLError("offline"), None),
        (TimeoutError(), None),
    ],
)
def test_http_client_errors(monkeypatch, error, expected):
    def fake_urlopen(request, timeout):
        raise error

    monkeypatch.setattr(pkg.urllib.request, "urlopen", fake_urlopen)
    assert HttpRegistry().lookup("pypi", "x") == expected


def test_huge_answers_are_not_read(monkeypatch):
    monkeypatch.setattr(pkg, "MAX_RESPONSE_BYTES", 10)
    monkeypatch.setattr(pkg.urllib.request, "urlopen", lambda r, timeout: FakeResponse(b"x" * 50))
    assert HttpRegistry().lookup("pypi", "x").releases >= pkg.ESTABLISHED_RELEASES


# --- end to end -----------------------------------------------------------------------------


def test_hook_reports_an_invented_package(tmp_path, isolated):
    isolated.answers[("pypi", "fastapi-auth-helper-pro")] = MISSING
    path = tmp_path / "requirements.txt"
    path.write_text("fastapi\nfastapi-auth-helper-pro\n", encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == 2
    assert stderr.getvalue().decode().splitlines()[1] == (
        "requirements.txt:2  ZTG-PKG-001 Package does not exist (CWE-1357)  "
        "check the exact name on the registry; it may be invented, do not publish or install it"
    )
