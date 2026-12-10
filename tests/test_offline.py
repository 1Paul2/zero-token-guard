"""Remembering for a few minutes that the servers cannot be reached (#94)."""

import json
import time
from pathlib import Path

from conftest import FakeOsv, FakeRegistry
from zero_token_guard.detectors import SourceFile
from zero_token_guard.detectors.packages.osv import VulnerabilitiesDetector, VulnerabilityCache
from zero_token_guard.detectors.packages.registry import PackageCache, PackageInfo, PackagesDetector
from zero_token_guard.doctor import run_checks
from zero_token_guard.offline import OFFLINE_FOR, NetworkMemory
from zero_token_guard.session import CACHE_DIR_ENV

NOW = 1_800_000_000.0
REQUIREMENTS = SourceFile(Path("requirements.txt"), "obscure-lib==1.0\nother-lib==2.0\n")


class Unreachable(FakeRegistry):
    """Every lookup fails, as without a network."""

    def __init__(self):
        super().__init__(default=None)


class OsvUnreachable(FakeOsv):
    def query(self, keys):
        super().query(keys)
        return None


def packages(memory, registry, clock=lambda: NOW, tmp_path=None, **kwargs):
    cache = PackageCache(tmp_path / "packages.json" if tmp_path else None)
    return PackagesDetector(registry=registry, cache=cache, clock=clock, network=memory, **kwargs)


def vulnerabilities(memory, database, clock=lambda: NOW):
    return VulnerabilitiesDetector(
        database=database, cache=VulnerabilityCache(None), clock=clock, network=memory
    )


# --- the memory itself ------------------------------------------------------------------------


def test_remembered_for_a_few_minutes(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    assert not memory.is_offline(NOW)
    memory.remember_offline(NOW)
    assert memory.is_offline(NOW) and memory.is_offline(NOW + OFFLINE_FOR - 1)
    assert not memory.is_offline(NOW + OFFLINE_FOR)
    # Only a time is stored, never a package name.
    assert set(json.loads((tmp_path / "offline.json").read_text())) == {"version", "until"}


def test_forget(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    memory.remember_offline(NOW)
    memory.forget()
    assert not memory.is_offline(NOW)
    memory.forget()  # nothing to forget: no error


def test_a_changed_clock_or_a_broken_file_does_not_stop_the_checks(tmp_path):
    path = tmp_path / "offline.json"
    memory = NetworkMemory(path)
    memory.remember_offline(NOW + 10 * OFFLINE_FOR)  # written by a clock set in the future
    assert not memory.is_offline(NOW)
    for broken in ("not json", "[]", '{"until": "soon"}', "{}"):
        path.write_text(broken)
        assert not memory.is_offline(NOW)


def test_never_raises(tmp_path):
    (tmp_path / "file").write_text("x")
    memory = NetworkMemory(tmp_path / "file" / "offline.json")  # its folder is a file
    memory.remember_offline(NOW)
    memory.forget()
    assert not memory.is_offline(NOW)
    nowhere = NetworkMemory(None)
    nowhere.remember_offline(NOW)
    nowhere.forget()
    assert not nowhere.is_offline(NOW)


def test_default_is_in_the_cache_folder(tmp_path):
    memory = NetworkMemory.default({CACHE_DIR_ENV: str(tmp_path)})
    assert memory.path == tmp_path / "offline.json"


# --- the packages detector --------------------------------------------------------------------


def test_registries_are_not_asked_again_while_offline(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    registry = Unreachable()
    packages(memory, registry).scan(REQUIREMENTS)
    assert len(registry.asked) == 2 and memory.is_offline(NOW)

    packages(memory, registry).scan(REQUIREMENTS)
    assert len(registry.asked) == 2  # skipped, no wait

    later = lambda: NOW + OFFLINE_FOR + 1  # noqa: E731
    packages(memory, registry, clock=later).scan(REQUIREMENTS)
    assert len(registry.asked) == 4  # asked again after a few minutes


def test_a_lookup_that_never_comes_back_counts_as_offline(tmp_path):
    class Hanging(FakeRegistry):
        def lookup(self, ecosystem, name):
            time.sleep(1)

    memory = NetworkMemory(tmp_path / "offline.json")
    packages(memory, Hanging(), timeout=0.05).scan(REQUIREMENTS)
    assert memory.is_offline(NOW)


def test_one_answer_is_enough_to_be_online(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    registry = FakeRegistry({("pypi", "obscure-lib"): None})  # one fails, the other answers
    packages(memory, registry).scan(REQUIREMENTS)
    assert not memory.is_offline(NOW)


def test_cached_answers_still_count_while_offline(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    missing = SourceFile(Path("requirements.txt"), "not-a-real-pkg-xyz==1.0\n")
    answer = FakeRegistry({("pypi", "not-a-real-pkg-xyz"): PackageInfo(exists=False)})
    assert packages(memory, answer, tmp_path=tmp_path).scan(missing)  # cached as missing
    memory.remember_offline(NOW)
    found = packages(memory, Unreachable(), tmp_path=tmp_path).scan(missing)
    assert [f.rule_id for f in found] == ["ZTG-PKG-001"]


def test_nothing_to_ask_writes_nothing(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    popular = SourceFile(Path("requirements.txt"), "requests==2.32.0\n")
    packages(memory, Unreachable()).scan(popular)
    assert not (tmp_path / "offline.json").exists()


# --- the vulnerabilities detector -------------------------------------------------------------


def test_osv_is_not_asked_again_while_offline(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    database = OsvUnreachable()
    vulnerabilities(memory, database).scan(REQUIREMENTS)
    assert len(database.asked) == 1 and memory.is_offline(NOW)
    vulnerabilities(memory, database).scan(REQUIREMENTS)
    assert len(database.asked) == 1


def test_the_first_failure_spares_the_other_detector(tmp_path):
    """The packages detector runs first; OSV must not wait again in the same edit."""
    memory = NetworkMemory(tmp_path / "offline.json")
    database = FakeOsv()
    packages(memory, Unreachable()).scan(REQUIREMENTS)
    assert vulnerabilities(memory, database).scan(REQUIREMENTS) == []
    assert database.asked == []


def test_osv_answering_writes_nothing(tmp_path):
    memory = NetworkMemory(tmp_path / "offline.json")
    vulnerabilities(memory, FakeOsv()).scan(REQUIREMENTS)
    assert not (tmp_path / "offline.json").exists()


# --- doctor -----------------------------------------------------------------------------------


def test_doctor_forgets_it_when_the_servers_answer(tmp_path):
    env = {CACHE_DIR_ENV: str(tmp_path / "cache"), "HOME": str(tmp_path / "home")}
    memory = NetworkMemory.default(env)
    memory.remember_offline(time.time())
    run_checks(tmp_path, env, registry=FakeRegistry(), database=FakeOsv())
    assert not memory.is_offline(time.time())


def test_doctor_keeps_it_while_a_server_does_not_answer(tmp_path):
    env = {CACHE_DIR_ENV: str(tmp_path / "cache"), "HOME": str(tmp_path / "home")}
    memory = NetworkMemory.default(env)
    memory.remember_offline(time.time())
    run_checks(tmp_path, env, registry=FakeRegistry(), database=OsvUnreachable())
    assert memory.is_offline(time.time())
