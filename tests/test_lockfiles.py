"""Lockfiles (#171): their exact versions go to OSV, and their downloads are checked offline.
OSV is never reached: the answers are mocked (see conftest.py)."""

import json
from pathlib import Path

import pytest

from conftest import FakeOsv
from zero_token_guard.detectors import (
    LockfileDetector,
    SourceFile,
    VulnerabilitiesDetector,
    default_detectors,
)
from zero_token_guard.detectors.base import Detector
from zero_token_guard.detectors.packages import osv
from zero_token_guard.detectors.packages.lockfiles import locked_packages
from zero_token_guard.detectors.packages.osv import VulnerabilityCache
from zero_token_guard.filters import DEFAULT_MAX_BYTES, FileFilter
from zero_token_guard.runner import scan_file

NOW = 1_800_000_000.0
REGISTRY = "https://registry.npmjs.org"


def packages(text, name):
    return [
        (p.name, p.version, p.line, p.via, p.hashed)
        for p in locked_packages(SourceFile(Path(name), text))
    ]


def check(text, name, answers):
    database = FakeOsv(answers)
    detector = VulnerabilitiesDetector(
        database=database, cache=VulnerabilityCache(None), clock=lambda: NOW
    )
    return detector.scan(SourceFile(Path(name), text)), database


def downloads(text, name):
    return [(f.rule_id, f.line) for f in LockfileDetector().scan(SourceFile(Path(name), text))]


# --- reading each format ----------------------------------------------------------------------

PACKAGE_LOCK = """{
  "name": "shop",
  "lockfileVersion": 3,
  "packages": {
    "": {
      "name": "shop",
      "dependencies": {
        "express": "^4.18.0"
      }
    },
    "node_modules/express": {
      "version": "4.18.2",
      "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz",
      "integrity": "sha512-abc",
      "dependencies": {
        "qs": "6.11.0"
      }
    },
    "node_modules/qs": {
      "version": "6.11.0",
      "resolved": "https://registry.npmjs.org/qs/-/qs-6.11.0.tgz",
      "integrity": "sha512-def"
    },
    "node_modules/express/node_modules/debug": {
      "version": "2.6.9",
      "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
      "integrity": "sha512-ghi"
    }
  }
}
"""


def test_package_lock():
    assert packages(PACKAGE_LOCK, "package-lock.json") == [
        ("express", "4.18.2", 11, "", True),
        ("qs", "6.11.0", 19, "express", True),
        ("debug", "2.6.9", 24, "express", True),
    ]


def test_package_lock_of_version_1():
    text = json.dumps(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "express": {
                    "version": "4.16.0",
                    "integrity": "sha512-a",
                    "dependencies": {"debug": {"version": "2.6.9", "integrity": "sha512-b"}},
                },
                "my-lib": {"version": "github:me/my-lib#0123456"},
            },
        },
        indent=2,
    )
    assert packages(text, "npm-shrinkwrap.json") == [
        ("express", "4.16.0", 4, "", True),
        ("debug", "2.6.9", 8, "express", True),
    ]


YARN_V1 = """# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.22.5"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.22.5.tgz#a1b2"
  integrity sha512-abc

lodash@^4.17.15:
  version "4.17.15"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz"
  integrity sha512-def
  dependencies:
    other "^1.0.0"
"""


def test_yarn_lock():
    assert packages(YARN_V1, "yarn.lock") == [
        ("@babel/core", "7.22.5", 4, "", True),
        ("lodash", "4.17.15", 9, "", True),
    ]


def test_yarn_berry_lock():
    text = """__metadata:
  version: 8

"lodash@npm:^4.17.15":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"
  checksum: 10c0/abc

"shop@workspace:.":
  version: 0.0.0-use.local
"""
    assert packages(text, "yarn.lock") == [("lodash", "4.17.15", 4, "", True)]


PNPM = """lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.15
        version: 4.17.15

packages:

  '@babel/core@7.22.5':
    resolution: {integrity: sha512-abc}

  lodash@4.17.15:
    resolution: {integrity: sha512-def}

  my-fork@https://codeload.github.com/me/fork/tar.gz/0123456789abcdef0123456789abcdef01234567:
    resolution: {tarball: https://codeload.github.com/me/fork/tar.gz/0123456789abcdef}
    version: 1.0.0

snapshots:

  lodash@4.17.15: {}
"""


def test_pnpm_lock():
    assert packages(PNPM, "pnpm-lock.yaml") == [
        ("@babel/core", "7.22.5", 12, "", True),
        ("lodash", "4.17.15", 15, "", True),
    ]


def test_pnpm_lock_of_version_5_and_6():
    text = "packages:\n\n  /lodash/4.17.15:\n    resolution: {integrity: sha512-a}\n"
    text += "\n  /@babel/core@7.22.5(react@18.2.0):\n    resolution: {integrity: sha512-b}\n"
    assert packages(text, "pnpm-lock.yaml") == [
        ("lodash", "4.17.15", 3, "", True),
        ("@babel/core", "7.22.5", 6, "", True),
    ]


POETRY = """[[package]]
name = "Jinja2"
version = "2.10"
files = [{file = "Jinja2-2.10-py2.py3-none-any.whl", hash = "sha256:abc"}]

[[package]]
name = "my-lib"
version = "0.1.0"
[package.source]
type = "git"
url = "https://github.com/me/my-lib.git"
"""


def test_poetry_lock():
    assert packages(POETRY, "poetry.lock") == [("jinja2", "2.10", 2, "", True)]


UV = """version = 1

[[package]]
name = "flask"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "jinja2" }]
sdist = { url = "https://files.example/flask-2.0.0.tar.gz", hash = "sha256:abc" }

[[package]]
name = "jinja2"
version = "2.10"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://files.example/jinja2-2.10.whl", hash = "sha256:def" }]

[[package]]
name = "shop"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "flask" }]
"""


def test_uv_lock():
    assert packages(UV, "uv.lock") == [
        ("flask", "2.0.0", 4, "", True),
        ("jinja2", "2.10", 11, "flask", True),
    ]


def test_pipfile_lock():
    text = json.dumps(
        {
            "default": {
                "jinja2": {"version": "==2.10", "hashes": ["sha256:abc"]},
                "my-lib": {"git": "https://github.com/me/my-lib.git", "ref": "abc"},
            },
            "develop": {"pytest": {"version": "==8.0.0", "hashes": []}},
        },
        indent=4,
    )
    assert packages(text, "Pipfile.lock") == [
        ("jinja2", "2.10", 3, "", True),
        ("pytest", "8.0.0", 15, "", False),
    ]


@pytest.mark.parametrize(
    "name", ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock"]
)
@pytest.mark.parametrize("text", ["", "{", "[[package]]\nname = 1\n", "\x00\x01", "[]"])
def test_broken_lockfiles_have_no_packages(name, text):
    assert packages(text, name) == []


# --- known vulnerabilities --------------------------------------------------------------------


def test_an_indirect_vulnerable_version_names_the_dependency_that_brings_it():
    findings, _ = check(PACKAGE_LOCK, "package-lock.json", {("npm", "qs", "6.11.0"): ("GHSA-x",)})
    assert [(f.rule_id, f.line) for f in findings] == [("ZTG-PKG-004", 19)]
    assert findings[0].message.endswith("npm package qs 6.11.0, brought by express (GHSA-x)")
    assert findings[0].fix_hint.startswith("update express, or qs alone in the lockfile,")


def test_a_direct_vulnerable_version_is_reported_as_before():
    findings, _ = check(UV, "uv.lock", {("pypi", "flask", "2.0.0"): ("PYSEC-1",)})
    assert findings[0].message.endswith("pypi package flask 2.0.0 (PYSEC-1)")


def test_a_lockfile_is_asked_in_one_large_batch(monkeypatch):
    monkeypatch.setattr(osv, "MAX_QUERIES", 2)
    monkeypatch.setattr(osv, "MAX_LOCKFILE_QUERIES", 3)
    _, database = check(PACKAGE_LOCK, "package-lock.json", {})
    assert [len(keys) for keys in database.asked] == [3]


def test_the_batches_go_out_together_and_one_failure_keeps_the_others(monkeypatch):
    monkeypatch.setattr(osv, "BATCH_SIZE", 2)

    class HalfBroken(FakeOsv):
        def query(self, keys):
            if any(name == "debug" for _, name, _ in keys):
                raise OSError("this batch failed")
            return super().query(keys)

    database = HalfBroken({("npm", "qs", "6.11.0"): ("GHSA-x",)})
    detector = VulnerabilitiesDetector(
        database=database, cache=VulnerabilityCache(None), clock=lambda: NOW
    )
    findings = detector.scan(SourceFile(Path("package-lock.json"), PACKAGE_LOCK))
    assert [len(keys) for keys in database.asked] == [2]  # the batch with debug raised
    assert [f.line for f in findings] == [19]


def test_lockfiles_are_checked_by_default():
    names = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "Pipfile.lock"]
    for detector in (VulnerabilitiesDetector(), LockfileDetector()):
        assert any(type(d) is type(detector) for d in default_detectors())
        assert all(detector.handles(Path(name)) for name in names)


# --- downloads (ZTG-PKG-005 and ZTG-PKG-006) ----------------------------------------------------


def lock(entry):
    data = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": entry}}
    return json.dumps(data, indent=2)


@pytest.mark.parametrize(
    ("entry", "rule"),
    [
        ({"version": "1.3.0", "resolved": "http://registry.example/left-pad-1.3.0.tgz",
          "integrity": "sha512-a"}, "ZTG-PKG-005"),
        ({"version": "1.3.0", "resolved": "https://files.example/left-pad-1.3.0.tgz"},
         "ZTG-PKG-006"),
    ],
)  # fmt: skip
def test_downloads_that_cannot_be_trusted(entry, rule):
    assert downloads(lock(entry), "package-lock.json") == [(rule, 5)]


@pytest.mark.parametrize(
    "entry",
    [
        {"version": "1.3.0", "resolved": f"{REGISTRY}/left-pad/-/left-pad-1.3.0.tgz",
         "integrity": "sha512-a"},
        {"version": "1.3.0", "resolved": "https://npm.company.example/left-pad-1.3.0.tgz",
         "integrity": "sha512-a"},
        {"version": "1.3.0",
         "resolved": "git+ssh://git@github.com/me/left-pad.git#0123456789abcdef0123456789abcdef01234567"},
        {"version": "1.3.0", "resolved": "file:../left-pad"},
        {"version": "1.3.0"},
    ],
)  # fmt: skip
def test_downloads_that_are_checked(entry):
    assert downloads(lock(entry), "package-lock.json") == []


def test_the_message_shows_only_the_host_of_the_address():
    entry = {"version": "1.3.0", "resolved": "http://user:t0ken@npm.company.example/a.tgz"}
    [finding] = LockfileDetector().scan(SourceFile(Path("package-lock.json"), lock(entry)))
    assert finding.message.endswith("npm package left-pad 1.3.0 from npm.company.example")
    assert "t0ken" not in finding.message


def test_yarn_downloads():
    text = 'left-pad@^1.3.0:\n  version "1.3.0"\n  resolved "http://registry.example/a.tgz"\n'
    assert downloads(text, "yarn.lock") == [("ZTG-PKG-005", 1)]
    text = 'left-pad@^1.3.0:\n  version "1.3.0"\n  resolved "https://files.example/a.tgz"\n'
    assert downloads(text, "yarn.lock") == [("ZTG-PKG-006", 1)]


def test_pipfile_lock_without_hashes():
    text = json.dumps({"default": {"jinja2": {"version": "==2.10", "hashes": []}}}, indent=4)
    assert downloads(text, "Pipfile.lock") == [("ZTG-PKG-006", 3)]


# --- size ------------------------------------------------------------------------------------


def test_lockfiles_have_their_own_size_limit(tmp_path):
    big = "x" * (DEFAULT_MAX_BYTES + 1)
    (tmp_path / "package-lock.json").write_text(big)
    (tmp_path / "app.py").write_text(big)
    files = FileFilter(root=tmp_path)
    assert files.should_scan(tmp_path / "package-lock.json")
    assert not files.should_scan(tmp_path / "app.py")


class Counter(Detector):
    name = "counter"

    def __init__(self):
        self.seen = []

    def scan(self, source):
        self.seen.append(source.path.name)
        return []


def test_a_large_lockfile_only_goes_to_the_detectors_that_read_versions(tmp_path):
    small = tmp_path / "small" / "package-lock.json"
    big = tmp_path / "big" / "package-lock.json"
    small.parent.mkdir()
    big.parent.mkdir()
    small.write_text(PACKAGE_LOCK)
    big.write_text(PACKAGE_LOCK + " " * DEFAULT_MAX_BYTES)
    other, reader = Counter(), Counter()
    reader.reads_large_lockfiles = True
    for path in (small, big):
        scan_file(path, [other, reader])
    assert other.seen == ["package-lock.json"]
    assert reader.seen == ["package-lock.json", "package-lock.json"]
