"""Decide which edited files are worth scanning.

Skips dependency and build folders, virtual environments, binary files and very large files,
plus any pattern from the config file. Every check uses the path, the file size or the first
KB of the file, so the decision is made before reading the whole file.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePath

from zero_token_guard.text import is_binary

#: Folder names that never contain the user's own source code (compared case-insensitively).
SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn",
        "node_modules", "bower_components", ".yarn", ".pnpm-store",
        "dist", "build", "out", ".next", ".nuxt", ".turbo", ".parcel-cache",
        "venv", ".venv", "site-packages", ".eggs", ".tox", ".nox",
        "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
        "htmlcov", ".gradle",
    }
)  # fmt: skip

#: Extensions of files that are binary or never contain source code.
BINARY_EXTENSIONS = frozenset(
    {
        # images
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".psd",
        # archives and packages
        ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".whl",
        # audio and video
        ".mp3", ".mp4", ".wav", ".ogg", ".flac", ".mov", ".avi", ".mkv", ".webm",
        # fonts
        ".ttf", ".otf", ".woff", ".woff2", ".eot",
        # compiled code and libraries
        ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe", ".class", ".o", ".a",
        ".lib", ".obj", ".wasm",
        # office documents and databases
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".db", ".sqlite", ".sqlite3",
    }
)  # fmt: skip

DEFAULT_MAX_BYTES = 1_000_000

#: Lockfiles list every package of a project, so they are often larger than the limit for
#: code. They have their own limit, and above `DEFAULT_MAX_BYTES` only the detectors that
#: read their versions run on them (#171).
LOCKFILE_NAMES = frozenset(
    {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
     "uv.lock", "pipfile.lock"}
)  # fmt: skip
LOCKFILE_MAX_BYTES = 30_000_000

#: How many bytes are read to tell binary files from text files.
SNIFF_BYTES = 1024


@dataclass(frozen=True)
class FileFilter:
    """File selection rules. `ignore_patterns` and `max_bytes` come from the config (#22).

    Ignore patterns:
    - without a "/", they match any file or folder name (`*.min.js`, `vendor`);
    - with a "/", they match the path relative to the project root (`generated/*`,
      `docs/legacy/`). `*` also crosses folders; a trailing "/" means "this folder".
    """

    root: Path | None = None
    ignore_patterns: tuple[str, ...] = ()
    max_bytes: int = DEFAULT_MAX_BYTES

    def should_scan(self, path: Path) -> bool:
        return self.skip_reason(path) is None

    # Correccion - Poll: un archivo de texto en UTF-16 ya no se toma por binario
    # Correccion - Poll: los lockfiles tienen su propio limite de tamano (#171)
    def skip_reason(self, path: Path) -> str | None:
        """Why `path` is skipped, or None if it should be scanned."""
        rel = self._relative(path)
        folders = rel.parts[:-1]

        if any(part.casefold() in SKIP_DIRS for part in folders):
            return "excluded folder"
        if path.suffix.casefold() in BINARY_EXTENSIONS:
            return "binary file type"
        if self._ignored_by_config(rel):
            return "ignored by config"

        try:
            if not path.is_file():
                return "not a file"
            if path.stat().st_size > self._limit(path):
                return "file too large"
            if self._inside_virtualenv(path, len(folders)):
                return "virtual environment"
            with path.open("rb") as stream:
                if is_binary(stream.read(SNIFF_BYTES)):
                    return "binary content"
        except OSError:
            return "unreadable"
        return None

    # Correccion - Poll: lo mismo para un archivo preparado en git
    # Correccion - Poll: los lockfiles tienen su propio limite de tamano (#171)
    def skip_reason_for_content(self, path: Path, data: bytes) -> str | None:
        """Like `skip_reason`, for content that is not on disk (a file staged in git)."""
        rel = self._relative(path)
        if any(part.casefold() in SKIP_DIRS for part in rel.parts[:-1]):
            return "excluded folder"
        if path.suffix.casefold() in BINARY_EXTENSIONS:
            return "binary file type"
        if self._ignored_by_config(rel):
            return "ignored by config"
        if len(data) > self._limit(path):
            return "file too large"
        if is_binary(data[:SNIFF_BYTES]):
            return "binary content"
        return None

    def _limit(self, path: Path) -> int:
        if path.name.casefold() in LOCKFILE_NAMES:
            return max(self.max_bytes, LOCKFILE_MAX_BYTES)
        return self.max_bytes

    def _relative(self, path: Path) -> PurePath:
        if self.root is not None:
            try:
                return path.relative_to(self.root)
            except ValueError:
                pass
        return PurePath(*path.parts[1:]) if path.anchor else PurePath(path)

    def _ignored_by_config(self, rel: PurePath) -> bool:
        posix = rel.as_posix().casefold()
        names = [part.casefold() for part in rel.parts]
        for raw in self.ignore_patterns:
            pattern = raw.strip().replace("\\", "/").casefold()
            if not pattern:
                continue
            if "/" not in pattern:
                if any(fnmatchcase(name, pattern) for name in names):
                    return True
            elif pattern.endswith("/"):
                if posix.startswith(pattern) or fnmatchcase(posix, pattern + "*"):
                    return True
            elif fnmatchcase(posix, pattern):
                return True
        return False

    @staticmethod
    def _inside_virtualenv(path: Path, depth: int) -> bool:
        """True if a folder between the file and the project root has a `pyvenv.cfg`,
        which marks a Python virtual environment whatever its name."""
        return any((parent / "pyvenv.cfg").is_file() for parent in path.parents[:depth])
