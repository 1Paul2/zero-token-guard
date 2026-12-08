"""The Spanish README (issue #42) must keep up with the English one: same sections, same
commands, same links between them."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGLISH = (ROOT / "README.md").read_text(encoding="utf-8")
SPANISH = (ROOT / "README.es.md").read_text(encoding="utf-8")

COMMAND = re.compile(r"^(zero-token-guard [^#\n]*?)\s*(?:#.*)?$", re.M)


def headings(text: str) -> list[str]:
    """The level of every heading, in order (the titles are translated)."""
    return [line.split(" ")[0] for line in text.splitlines() if re.match(r"^#{1,4} ", line)]


def test_both_versions_link_to_each_other():
    assert "[Español](README.es.md)" in ENGLISH.split("\n## ")[0]
    assert "[English](README.md)" in SPANISH.split("\n## ")[0]


def test_same_sections():
    assert headings(SPANISH) == headings(ENGLISH)


def commands(text: str) -> list[str]:
    """The zero-token-guard commands in the code blocks, without their comments."""
    blocks = "\n".join(re.findall(r"^```\w*\n(.*?)^```", text, re.M | re.S))
    return COMMAND.findall(blocks)


def test_same_commands():
    assert commands(ENGLISH)  # the pattern still finds them
    assert commands(SPANISH) == commands(ENGLISH)


def test_same_config_keys():
    keys = re.compile(r"^(\w[\w-]*) *=", re.M)
    assert "min_severity" in keys.findall(ENGLISH)
    assert keys.findall(SPANISH) == keys.findall(ENGLISH)


def test_same_numbers_in_the_benchmark():
    def benchmark(text: str) -> list[str]:
        section = text.split("## Benchmark", 1)[1].split("\n## ", 1)[0]
        return re.findall(r"[+-]?\d+%|\d+ (?:de|of) 18", section)

    english = [n.replace(" of ", " de ") for n in benchmark(ENGLISH)]
    assert benchmark(SPANISH) == english
