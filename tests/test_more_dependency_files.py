"""More files that declare dependencies (#172): Pipfile, setup.py, setup.cfg, inline script
metadata, [tool.uv], Cargo.toml, go.mod, Gemfile and composer.json. No test uses the network
(see conftest.py)."""

import io
import json
from pathlib import Path

import pytest

from conftest import DAY, FakeOsv, FakeRegistry
from zero_token_guard.detectors import PackagesDetector, SourceFile, VulnerabilitiesDetector
from zero_token_guard.detectors.packages import registry as pkg
from zero_token_guard.detectors.packages.dependencies import declared, dependencies
from zero_token_guard.detectors.packages.osv import VulnerabilityCache, pinned_dependencies
from zero_token_guard.detectors.packages.registry import HttpRegistry, PackageCache, PackageInfo

NOW = 1_800_000_000.0
MISSING = PackageInfo(exists=False)


def names(text, name):
    return [(d.ecosystem, d.name, d.line) for d in dependencies(SourceFile(Path(name), text))]


def pins(text, name):
    return [
        (p.ecosystem, p.name, p.version) for p in pinned_dependencies(SourceFile(Path(name), text))
    ]


def missing(text, name, answers):
    detector = PackagesDetector(
        registry=FakeRegistry(answers), cache=PackageCache(None), clock=lambda: NOW
    )
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


# --- Python files -----------------------------------------------------------------------------

PIPFILE = """[[source]]
url = "https://pypi.org/simple"
name = "pypi"

[packages]
Flask = "==3.1.0"
requests = "*"
my-lib = {path = "./lib", editable = true}
django = {version = "==4.2.0"}

[dev-packages]
pytest = ">=8"
"""


def test_pipfile():
    assert names(PIPFILE, "Pipfile") == [
        ("pypi", "flask", 6),
        ("pypi", "requests", 7),
        ("pypi", "django", 9),
        ("pypi", "pytest", 12),
    ]
    assert pins(PIPFILE, "Pipfile") == [("pypi", "flask", "3.1.0"), ("pypi", "django", "4.2.0")]


def test_a_pipfile_with_a_private_index_is_not_looked_up():
    text = '[[source]]\nurl = "https://pypi.company.example/simple"\n\n[packages]\nx = "*"\n'
    assert names(text, "Pipfile") == []


SETUP_PY = """from setuptools import setup

setup(
    name="shop",
    install_requires=["flask>=2.0", "jinja2==2.10 ; python_version >= '3.8'"],
    extras_require={"dev": ["pytest"], "docs": ("sphinx[all]",)},
    tests_require=[REQUIREMENT],
)
"""


def test_setup_py():
    assert names(SETUP_PY, "setup.py") == [
        ("pypi", "flask", 5),
        ("pypi", "jinja2", 5),
        ("pypi", "pytest", 6),
        ("pypi", "sphinx", 6),
    ]
    assert pins(SETUP_PY, "setup.py") == [("pypi", "jinja2", "2.10")]


def test_setup_cfg():
    text = """[metadata]
name = shop

[options]
install_requires =
    flask>=2.0
    jinja2==2.10

[options.extras_require]
dev =
    pytest
"""
    assert names(text, "setup.cfg") == [
        ("pypi", "flask", 6),
        ("pypi", "jinja2", 7),
        ("pypi", "pytest", 11),
    ]


INLINE = """# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "requests<3",
#   "rich==13.0.0",
# ]
# ///
import requests
"""


def test_inline_script_metadata():
    assert names(INLINE, "tool.py") == [("pypi", "requests", 4), ("pypi", "rich", 5)]
    assert pins(INLINE, "tool.py") == [("pypi", "rich", "13.0.0")]


@pytest.mark.parametrize(
    "text",
    [
        "import requests\n",
        "# /// script\n# dependencies = ['x']\nimport requests\n",  # the block never ends
        "# /// script\n# dependencies = [\n# ///\n",  # not TOML
    ],
)
def test_scripts_without_metadata(text):
    assert names(text, "tool.py") == []


def test_uv_dev_dependencies():
    text = '[project]\nname = "shop"\n\n[tool.uv]\ndev-dependencies = ["pytest==8.0.0"]\n'
    assert names(text, "pyproject.toml") == [("pypi", "pytest", 5)]
    assert pins(text, "pyproject.toml") == [("pypi", "pytest", "8.0.0")]


# --- other ecosystems -------------------------------------------------------------------------

CARGO = """[package]
name = "shop"

[dependencies]
serde = { version = "1.0", features = ["derive"] }
time = "=0.1.43"
mine = { path = "../mine" }
fork = { git = "https://github.com/me/fork" }
json = { package = "serde_json", version = "1" }

[target.'cfg(unix)'.dependencies]
libc = "0.2"
"""


def test_cargo_toml():
    assert names(CARGO, "Cargo.toml") == [
        ("cargo", "serde", 5),
        ("cargo", "time", 6),
        ("cargo", "serde_json", 9),
        ("cargo", "libc", 12),
    ]
    assert pins(CARGO, "Cargo.toml") == [("cargo", "time", "0.1.43")]


GO_MOD = """module example.com/shop

go 1.22

require github.com/gin-gonic/gin v1.9.1

require (
\tgolang.org/x/text v0.3.0 // indirect
\tgithub.com/company/internal v1.0.0
)

replace github.com/company/internal => ../internal
"""


def test_go_mod():
    assert names(GO_MOD, "go.mod") == [
        ("go", "github.com/gin-gonic/gin", 5),
        ("go", "golang.org/x/text", 8),
    ]
    assert pins(GO_MOD, "go.mod") == [
        ("go", "github.com/gin-gonic/gin", "v1.9.1"),
        ("go", "golang.org/x/text", "v0.3.0"),
    ]


def test_go_modules_are_not_looked_up_in_a_registry():
    detector = PackagesDetector(
        registry=FakeRegistry({}, default=MISSING), cache=PackageCache(None), clock=lambda: NOW
    )
    assert detector.scan(SourceFile(Path("go.mod"), GO_MOD)) == []
    assert detector.registry.asked == []


GEMFILE = """source "https://rubygems.org"

gem "rails", "7.0.0"
gem 'puma', '~> 6.0'
gem "mine", path: "../mine"
gem "fork", git: "https://github.com/me/fork"

source "https://gems.company.example" do
  gem "internal"
end

group :test do
  gem "rspec-rails"
end
"""


def test_gemfile():
    assert names(GEMFILE, "Gemfile") == [
        ("rubygems", "rails", 3),
        ("rubygems", "puma", 4),
        ("rubygems", "rspec-rails", 13),
    ]
    assert pins(GEMFILE, "Gemfile") == [("rubygems", "rails", "7.0.0")]


def test_a_gemfile_with_only_a_private_source_is_not_looked_up():
    assert names('source "https://gems.company.example"\ngem "internal"\n', "Gemfile") == []


COMPOSER = """{
    "require": {
        "php": ">=8.1",
        "ext-json": "*",
        "guzzlehttp/guzzle": "6.5.0",
        "Monolog/Monolog": "^3.0"
    },
    "require-dev": {
        "phpunit/phpunit": "^10"
    }
}
"""


def test_composer_json():
    assert names(COMPOSER, "composer.json") == [
        ("packagist", "guzzlehttp/guzzle", 5),
        ("packagist", "monolog/monolog", 6),
        ("packagist", "phpunit/phpunit", 9),
    ]
    assert pins(COMPOSER, "composer.json") == [("packagist", "guzzlehttp/guzzle", "6.5.0")]


def test_composer_with_its_own_repositories_is_not_looked_up():
    data = json.loads(COMPOSER) | {"repositories": [{"type": "vcs", "url": "https://x"}]}
    assert names(json.dumps(data), "composer.json") == []


@pytest.mark.parametrize(
    "name", ["Pipfile", "setup.py", "setup.cfg", "Cargo.toml", "go.mod", "Gemfile", "composer.json"]
)
@pytest.mark.parametrize("text", ["", "{", "[[", "setup(", "\x00", "[options]\n x"])
def test_broken_files_declare_nothing(name, text):
    assert declared(SourceFile(Path(name), text)) == []


# --- detectors --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "name", "ecosystem", "package", "line"),
    [
        ('[packages]\nflask-secure-sessions-helper = "*"\n', "Pipfile", "pypi",
         "flask-secure-sessions-helper", 2),
        ('[dependencies]\nserde-fast-helper-pro = "1"\n', "Cargo.toml", "cargo",
         "serde-fast-helper-pro", 2),
        ('source "https://rubygems.org"\ngem "rails-secure-helper-pro"\n', "Gemfile", "rubygems",
         "rails-secure-helper-pro", 2),
        ('{"require": {"acme/secure-helper-pro": "^1"}}', "composer.json", "packagist",
         "acme/secure-helper-pro", 1),
    ],
)  # fmt: skip
def test_a_package_that_does_not_exist(text, name, ecosystem, package, line):
    assert missing(text, name, {(ecosystem, package): MISSING}) == [("ZTG-PKG-001", line)]


def test_known_vulnerabilities_of_the_new_ecosystems():
    answers = {
        ("cargo", "time", "0.1.43"): ("GHSA-wcg3-cvx6-7396",),
        ("go", "golang.org/x/text", "v0.3.0"): ("GO-2020-0015",),
    }
    detector = VulnerabilitiesDetector(
        database=FakeOsv(answers), cache=VulnerabilityCache(None), clock=lambda: NOW
    )
    for text, name, line in ((CARGO, "Cargo.toml", 6), (GO_MOD, "go.mod", 8)):
        found = detector.scan(SourceFile(Path(name), text))
        assert [(f.rule_id, f.line) for f in found] == [("ZTG-PKG-004", line)]


def test_popular_packages_of_the_new_ecosystems_are_not_looked_up():
    registry = FakeRegistry({})
    detector = PackagesDetector(registry=registry, cache=PackageCache(None), clock=lambda: NOW)
    detector.scan(SourceFile(Path("Cargo.toml"), '[dependencies]\nserde = "1"\ntokio = "1"\n'))
    assert registry.asked == []


def test_a_name_one_typo_from_a_popular_crate():
    young = PackageInfo(True, first_release=NOW - 60 * DAY, releases=2)
    found = missing(
        '[dependencies]\nserde_jsn = "1"\n', "Cargo.toml", {("cargo", "serde_jsn"): young}
    )
    assert found == [("ZTG-PKG-003", 2)]


# --- the HTTP client (urlopen is replaced; nothing leaves the machine) ----------------------


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.mark.parametrize(
    ("ecosystem", "name", "url", "body", "releases"),
    [
        ("cargo", "serde", "https://crates.io/api/v1/crates/serde",
         {"crate": {"created_at": "2014-12-05T20:20:39.487502Z"}, "versions": [{}, {}]}, 2),
        ("rubygems", "rails", "https://rubygems.org/api/v1/versions/rails.json",
         [{"created_at": "2009-07-25T18:01:49.000Z"}], 1),
        ("packagist", "guzzlehttp/guzzle", "https://repo.packagist.org/p2/guzzlehttp/guzzle.json",
         {"packages": {"guzzlehttp/guzzle": [{"time": "2011-11-14T01:56:54+00:00"}]}}, 1),
    ],
)  # fmt: skip
def test_http_client_of_the_new_registries(monkeypatch, ecosystem, name, url, body, releases):
    seen = []

    def fake_urlopen(request, timeout):
        seen.append(request.full_url)
        return FakeResponse(json.dumps(body).encode())

    monkeypatch.setattr(pkg.urllib.request, "urlopen", fake_urlopen)
    info = HttpRegistry().lookup(ecosystem, name)
    assert seen == [url]
    assert info.exists and info.releases == releases and info.first_release > 0


def test_go_has_no_registry_to_ask(monkeypatch):
    monkeypatch.setattr(pkg.urllib.request, "urlopen", lambda *a, **k: pytest.fail("asked"))
    assert HttpRegistry().lookup("go", "github.com/gin-gonic/gin") is None
