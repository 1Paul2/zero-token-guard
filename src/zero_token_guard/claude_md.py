"""Add the security snippet (#31) to CLAUDE.md, and take it out again (issue #32).

The snippet goes between two markers, so it can be found, updated and removed without
touching anything else in the file:

    <!-- zero-token-guard:start -->
    ## Security rules (zero-token-guard)
    ...
    <!-- zero-token-guard:end -->

- No CLAUDE.md: it is created with the block.
- A CLAUDE.md without the markers: the block is added at the end, after a blank line.
- The markers are there: only the text between them is replaced (or nothing, if it is
  already the current snippet).
- `uninstall` removes the block and the blank line before it; a file left empty is deleted.

The file keeps its line endings (CRLF on Windows) and byte order mark, so `install` followed
by `uninstall` gives back the same bytes. A file with only one of the two markers is never
changed: it is not clear what to replace.
"""

from __future__ import annotations

import codecs
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path

from zero_token_guard.install import SettingsError, global_settings
from zero_token_guard.snippet import snippet

START = "<!-- zero-token-guard:start -->"
END = "<!-- zero-token-guard:end -->"
NAME = "CLAUDE.md"


def project_claude_md(project: Path) -> Path:
    """The project's CLAUDE.md: `./CLAUDE.md`, or `./.claude/CLAUDE.md` if only that exists
    (Claude Code reads both)."""
    root, inner = project / NAME, project / ".claude" / NAME
    return inner if inner.exists() and not root.exists() else root


def global_claude_md(env: Mapping[str, str] | None = None) -> Path:
    """The user's CLAUDE.md, read in every project: next to the user settings."""
    return global_settings(env).parent / NAME


def block(newline: str = "\n") -> str:
    text = f"{START}\n{snippet()}{END}\n"
    return text.replace("\n", newline)


class _File:
    """The text of a CLAUDE.md with its line endings and byte order mark."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.exists = path.exists()
        self.bom = False
        self.newline = "\n"  # a new file uses LF, like the rest of the repository
        self.text = ""
        if self.exists:
            try:
                data = path.read_bytes()
                self.text = data.decode("utf-8-sig")
            except (OSError, UnicodeDecodeError) as error:
                raise SettingsError(f"{path}: cannot be read ({type(error).__name__})") from None
            self.bom = data.startswith(codecs.BOM_UTF8)
            self.newline = "\r\n" if "\r\n" in self.text else "\n"

    def markers(self) -> tuple[int, int] | None:
        """Where the block starts and ends (end includes the END line). None if absent."""
        start, end = self.text.find(START), self.text.find(END)
        if start == -1 and end == -1:
            return None
        if start == -1 or end == -1 or end < start or self.text.count(START) > 1:
            raise SettingsError(
                f"{self.path}: the zero-token-guard markers are incomplete or repeated; "
                "fix them by hand, the file was not changed"
            )
        stop = end + len(END)
        stop += len(self.newline) if self.text.startswith(self.newline, stop) else 0
        return start, stop

    def write(self, text: str) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            data = (codecs.BOM_UTF8 if self.bom else b"") + text.encode("utf-8")
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".claude-md-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                os.replace(tmp, self.path)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        except OSError as error:
            raise SettingsError(
                f"{self.path}: cannot be written ({type(error).__name__})"
            ) from None


def add_snippet(path: Path) -> str:
    """Add or update the snippet in the CLAUDE.md at `path`. Returns a one-line message."""
    current = _File(path)
    new_block = block(current.newline)
    where = current.markers()
    if where is not None:
        start, stop = where
        if current.text[start:stop] == new_block:
            return f"the security rules in {path} are up to date"
        current.write(current.text[:start] + new_block + current.text[stop:])
        return f"updated the security rules in {path}"
    text = current.text
    if text.strip():
        nl = current.newline
        text = (text if text.endswith(nl) else text + nl) + nl + new_block
    else:
        text = new_block
    current.write(text)
    if current.exists:
        return f"added the security rules for Claude to {path}"
    return f"created {path} with the security rules for Claude"


def remove_snippet(path: Path) -> str:
    """Remove the snippet from the CLAUDE.md at `path`, keeping the rest of the file."""
    current = _File(path)
    where = current.markers() if current.exists else None
    if where is None:
        return f"no security rules in {path}; nothing changed"
    start, stop = where
    before, after = current.text[:start], current.text[stop:]
    nl = current.newline
    if before.endswith(nl + nl):
        before = before[: -len(nl)]  # the blank line add_snippet put before the block
    text = before + after
    if not text.strip():
        path.unlink()
        return f"removed the security rules: deleted {path}, which held nothing else"
    current.write(text)
    return f"removed the security rules from {path}"
