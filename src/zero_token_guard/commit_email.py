"""Commit email check (issue #29): warn before a commit publishes a personal email address.

Every commit records the author's and committer's email. Once pushed to GitHub, anyone can
read it, and it cannot be taken back. GitHub gives each account a private address
(`ID+USERNAME@users.noreply.github.com`) for this.

The check runs in the pre-commit check (`scan --staged`, #28) and in `doctor` (#25). It
looks at the email git will actually use (`git var`, which follows `git config user.email`
and the GIT_AUTHOR_EMAIL / GIT_COMMITTER_EMAIL variables) and only cares about repositories
with a GitHub remote. The config file decides what happens (`[commit-email]`, #22):
`mode = "warn"` (default) only warns, `"block"` stops the commit, `"off"` skips the check,
and `allow` lists addresses (or whole domains) meant to be public.

The address is always shown masked, like every other personal value (privacy.py).
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from zero_token_guard.config import Config
from zero_token_guard.privacy import mask

NOREPLY_DOMAIN = "users.noreply.github.com"
GIT_TIMEOUT = 30

GITHUB_HOST = "github.com"
#: The host of an scp-like remote: `git@github.com:owner/repo.git`.
SCP_LIKE = re.compile(r"^(?:[^@/]+@)?([^:/]+):")
IDENT_EMAIL = re.compile(r"<([^<>]*)>")

OK, WARN, BLOCK, SKIP = "ok", "warn", "block", "skip"


@dataclass(frozen=True)
class EmailCheck:
    """`status` is ok, warn, block or skip; `message` (at most 3 lines) is shown to the
    user for warn and block; `reason` is a short explanation for `doctor`."""

    status: str
    reason: str
    message: str = ""


def _git(args: list[str], cwd: Path) -> str | None:
    """Output of a git command (never through a shell), or None if it fails."""
    try:
        completed = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, timeout=GIT_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout.decode("utf-8", "replace")


def commit_emails(root: Path) -> list[str]:
    """The author and committer emails git would record, without duplicates."""
    found: list[str] = []
    for ident in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        output = _git(["var", ident], root)
        match = IDENT_EMAIL.search(output or "")
        if match and match.group(1).strip() and match.group(1).strip() not in found:
            found.append(match.group(1).strip())
    return found


def remote_host(url: str) -> str:
    """The host of a remote URL (https://, ssh://, git@host:path), lowercase."""
    if "://" in url:
        # scheme://[user@]host[:port]/path, parsed by hand: privacy.py keeps every urllib
        # import inside the network modules, and this module never uses the network.
        authority = url.split("://", 1)[1].split("/", 1)[0]
        return authority.rpartition("@")[2].split(":", 1)[0].casefold()
    match = SCP_LIKE.match(url)
    return match.group(1).casefold() if match else ""


def is_github_url(url: str) -> bool:
    """github.com or one of its subdomains (ssh.github.com), not a look-alike host."""
    host = remote_host(url)
    return host == GITHUB_HOST or host.endswith("." + GITHUB_HOST)


def has_github_remote(root: Path) -> bool:
    output = _git(["remote", "-v"], root) or ""
    urls = [words[1] for words in map(str.split, output.splitlines()) if len(words) >= 2]
    return any(is_github_url(url) for url in urls)  # each line: <name> <url> (fetch|push)


def is_noreply(email: str) -> bool:
    return email.casefold().endswith("@" + NOREPLY_DOMAIN)


def is_allowed(email: str, allow: Iterable[str]) -> bool:
    """An address in `allow`, or an address at a domain in `allow`."""
    email = email.casefold()
    domain = email.rpartition("@")[2]
    allowed = {item.strip().casefold() for item in allow if item.strip()}
    return email in allowed or domain in allowed


def warning(email: str, blocked: bool) -> str:
    """The explanation and the fix, in 3 lines."""
    start = "commit blocked: your commits would publish" if blocked else "your commits will publish"
    return (
        f"zero-token-guard: {start} the email {mask(email)}, and anyone can read it on GitHub.\n"
        "  fix: copy your noreply address from https://github.com/settings/emails and run "
        'git config user.email "<that address>"\n'
        '  there, also turn on "Keep my email addresses private" and "Block command line '
        'pushes that expose my email".\n'
    )


def check_commit_email(root: Path, config: Config) -> EmailCheck:
    """Check the email the next commit in the repository at `root` would publish."""
    if config.commit_email_mode == "off":
        return EmailCheck(SKIP, "turned off in the config file")
    if not has_github_remote(root):
        return EmailCheck(SKIP, "no GitHub remote")
    emails = commit_emails(root)
    if not emails:
        return EmailCheck(SKIP, "no commit email configured")
    exposed = [
        e for e in emails if not is_noreply(e) and not is_allowed(e, config.commit_email_allow)
    ]
    if not exposed:
        return EmailCheck(OK, "noreply or allowed address")
    blocked = config.commit_email_mode == "block"
    return EmailCheck(
        BLOCK if blocked else WARN,
        f"{mask(exposed[0])} is not a noreply address",
        warning(exposed[0], blocked),
    )
