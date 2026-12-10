"""What the place of a file says about its code."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

#: Words in the name of a file, folder or class for tests or local development.
NON_PRODUCTION_WORDS = ("test", "dev", "local", "debug", "example", "sample")


def for_development(path: Path, classes: Iterable[str] = ()) -> bool:
    """`tests/conftest.py`, `settings/local.py`, `class TestingConfig`: here a weaker option is
    normal."""
    places = [name.casefold() for name in (*path.parts[-3:], *classes)]
    return any(word in place for place in places for word in NON_PRODUCTION_WORDS)
