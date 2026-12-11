"""What the place of a file says about its code."""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import cache
from pathlib import Path

#: Words in the name of a file, folder or class for tests or local development.
NON_PRODUCTION_WORDS = frozenset(
    {
        "test", "tests", "testing", "unittest", "unittests", "conftest", "e2e", "spec", "specs",
        "mock", "mocks", "fixture", "fixtures", "dev", "devel", "develop", "development",
        "local", "debug", "example", "examples", "sample", "samples",
    }
)  # fmt: skip
#: The same words joined to another one: `testsettings.py`, `devsettings.py`.
JOINED_WORD = re.compile(
    r"(?:test|dev|local|debug|example|sample)(?:settings|config|utils|app|project|data|case|server)s?"
)
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+(?:2e)?")
#: Files and folders that are at the top of a project.
PROJECT_MARKS = ("pyproject.toml", "package.json", "setup.py", "manage.py", "go.mod", "pom.xml")


# Correccion - Poll: solo cuenta la parte de la ruta que esta dentro del proyecto
# Correccion - Poll: mira toda esa parte, no solo las tres ultimas carpetas
def for_development(path: Path, classes: Iterable[str] = ()) -> bool:
    """`tests/conftest.py`, `settings/local.py`, `class TestingConfig`: here a weaker option is
    normal."""
    return any(
        word.casefold() in NON_PRODUCTION_WORDS or JOINED_WORD.fullmatch(word.casefold())
        for name in (*inside_project(path).parts, *classes)
        for word in WORD.findall(name)
    )


def inside_project(path: Path) -> Path:
    """The path from the top of its project. The folders above say nothing about the code:
    in `C:/dev/test-shop/settings.py`, only `settings.py` counts."""
    if not path.is_absolute():
        return path
    top = _project_folder(path.parent)
    # Without a known project, the folder of the file is still a good sign: `tests/app.py`.
    return path.relative_to(top) if top else Path(*path.parts[-2:])


@cache
def _project_folder(folder: Path) -> Path | None:
    parents = [folder, *folder.parents]
    return next((p for p in parents if (p / ".git").exists()), None) or next(
        (p for p in parents if any((p / mark).exists() for mark in PROJECT_MARKS)), None
    )
