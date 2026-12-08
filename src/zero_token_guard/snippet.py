"""The minimal security snippet for CLAUDE.md (issue #31).

About 20 lines of concrete rules that Claude reads at the start of every session, so many
problems are never written in the first place. The hook stays the safety net for the rest.

The rules are written for this project, based on the ideas of the OpenSSF "Security-Focused
Guide for AI Code Assistant Instructions" (CC BY 4.0, credited in NOTICE). Following the
guide, they are concrete instructions: it notes that persona prompts such as "act as a
security expert" do not make the generated code more secure.

`install` adds the snippet to CLAUDE.md and `uninstall` removes it (#32).
"""

from __future__ import annotations

from importlib.resources import files

SNIPPET_FILE = "claude_snippet.md"


def snippet() -> str:
    """The snippet's text, ending with a single newline."""
    text = files("zero_token_guard").joinpath(SNIPPET_FILE).read_text(encoding="utf-8")
    return text.strip() + "\n"
