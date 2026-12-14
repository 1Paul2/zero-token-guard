"""Shared test setup: no test touches the network, the user's cache folder or home folder."""

import time

import pytest

from zero_token_guard.detectors.packages import osv
from zero_token_guard.detectors.packages import registry as packages
from zero_token_guard.detectors.packages.registry import PackageInfo
from zero_token_guard.session import CACHE_DIR_ENV

DAY = 24 * 3600
ESTABLISHED = PackageInfo(True, first_release=0.0, releases=50)


class FakeRegistry:
    """Registry answers for tests. Unknown names are long-established packages."""

    def __init__(self, answers=None, default=ESTABLISHED):
        self.answers = dict(answers or {})
        self.default = default
        self.asked = []

    def lookup(self, ecosystem, name):
        self.asked.append((ecosystem, name))
        return self.answers.get((ecosystem, name), self.default)


#: Names used by the example files in tests/rules (ZTG-PKG-*) and examples/ (#33).
EXAMPLE_ANSWERS = {
    ("pypi", "flask-secure-sessions-helper"): PackageInfo(exists=False),
    ("pypi", "fastapi-jwt-auth-helper-pro"): PackageInfo(exists=False),
    ("npm", "express-secure-session-guard"): PackageInfo(exists=False),
    ("cargo", "serde-fast-json-helper"): PackageInfo(exists=False),
    ("rubygems", "rails-secure-session-helper"): PackageInfo(exists=False),
    ("pypi", "flask-login-manager-plus"): PackageInfo(True, time.time() - 5 * DAY, releases=1),
    ("pypi", "reqeusts"): PackageInfo(True, first_release=0.0, releases=1),
}


class FakeOsv:
    """OSV answers for tests (#48). Versions not listed have no known vulnerability."""

    def __init__(self, answers=None):
        self.answers = dict(answers or {})
        self.asked = []

    def query(self, keys):
        self.asked.append(list(keys))
        return {key: tuple(self.answers.get(key, ())) for key in keys}


#: Versions used by the example files in tests/rules (ZTG-PKG-004) and examples/, with real
#: advisory IDs that OSV gives for them.
EXAMPLE_VULNS = {
    ("pypi", "jinja2", "2.10"): ("GHSA-462w-v97r-4m45", "GHSA-g3rq-g295-4j3m", "PYSEC-2019-217"),
    ("npm", "lodash", "4.17.15"): ("GHSA-29mw-wpgm-hmr9", "GHSA-p6mc-m468-83gw"),
    ("go", "golang.org/x/text", "v0.3.0"): ("GO-2020-0015",),
}


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path_factory):
    monkeypatch.setenv(CACHE_DIR_ENV, str(tmp_path_factory.mktemp("cache")))
    # The user's own ~/.zero-token-guard.toml must never change a test's result, and
    # `install --global` must never touch the real ~/.claude/settings.json.
    home = str(tmp_path_factory.mktemp("home"))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    # The commit email check (#29) must see each test repository's own git config.
    for name in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL", "EMAIL"):
        monkeypatch.delenv(name, raising=False)
    registry = FakeRegistry(EXAMPLE_ANSWERS)
    monkeypatch.setattr(packages, "_default_registry", registry)
    monkeypatch.setattr(osv, "_default_database", FakeOsv(EXAMPLE_VULNS))
    # A real request would fail loudly instead of reaching the network.
    monkeypatch.setattr(packages.urllib.request, "urlopen", _no_network)
    return registry


def _no_network(*args, **kwargs):
    raise AssertionError("tests must not use the network")
