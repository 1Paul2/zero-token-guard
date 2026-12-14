"""Rules for the SQL migrations of Supabase projects (#159). Works offline.

In Supabase the browser talks to the database with a public key that is in every page, so
row level security (RLS) is what keeps one user from reading or changing the rows of another.
Supabase turns it on for tables made in its dashboard, but not for tables made by migrations,
which is how agents make them. Only files under a `supabase/` folder are read: in other
projects a table without RLS is normal.

- ZTG-SB-001 A table of the `public` schema created without `enable row level security`,
  neither in the same file nor in another migration of the folder.
- ZTG-SB-002 `disable row level security`.
- ZTG-SB-003 A policy that lets anyone insert, update or delete any row (`using (true)` or
  `with check (true)`).
- ZTG-SB-004 (medium) `grant all ... to anon`: every right on the table for visitors who have
  not signed in.
- ZTG-SB-005 (medium) A `security definer` function without `set search_path`, which then
  runs with the rights of its owner and can be made to call objects of another schema.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "supabase"
CHEAT_SHEET = "Database_Security_Cheat_Sheet"


def _rule(rule_id, title, severity, cwe, owasp, fix_hint) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, CHEAT_SHEET, DETECTOR_NAME)
    )


NO_RLS_RULE = _rule(
    "ZTG-SB-001",
    "Supabase table without row level security",
    Severity.HIGH,
    "CWE-862",
    "A01",
    "add alter table <name> enable row level security; and a policy for each action",
)
RLS_OFF_RULE = _rule(
    "ZTG-SB-002",
    "Row level security turned off",
    Severity.HIGH,
    "CWE-862",
    "A01",
    "keep row level security on and write a policy for what must be allowed",
)
OPEN_POLICY_RULE = _rule(
    "ZTG-SB-003",
    "Policy that lets anyone change every row",
    Severity.HIGH,
    "CWE-862",
    "A01",
    "check the owner of the row in the policy, such as using (auth.uid() = user_id)",
)
GRANT_ANON_RULE = _rule(
    "ZTG-SB-004",
    "Every right given to visitors who have not signed in",
    Severity.MEDIUM,
    "CWE-732",
    "A01",
    "grant anon only what it needs (select), and rely on row level security for the rest",
)
SEARCH_PATH_RULE = _rule(
    "ZTG-SB-005",
    "Security definer function without a fixed search path",
    Severity.MEDIUM,
    "CWE-427",
    "A03",
    "add set search_path = '' to the function and write every name with its schema",
)

NAME = r'(?:"[^"]+"|[\w$]+)'
QUALIFIED = rf"(?:{NAME}\s*\.\s*)?{NAME}"
CREATE_TABLE = re.compile(
    rf"^\s*create\s+(?:unlogged\s+)?table\s+"
    rf"(?:if\s+not\s+exists\s+)?({QUALIFIED})",
    re.IGNORECASE,
)
ENABLE_RLS = re.compile(
    rf"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({QUALIFIED})\s+enable\s+row\s+level\s+security",
    re.IGNORECASE,
)
DISABLE_RLS = re.compile(r"\bdisable\s+row\s+level\s+security\b", re.IGNORECASE)
GRANT_ALL_ANON = re.compile(
    r"^\s*grant\s+all\b(?:\s+privileges)?\s+on\b[^;]*?\bto\s+(?:[\w\", ]*\b)?anon\b", re.IGNORECASE
)
CREATE_POLICY = re.compile(r"^\s*create\s+policy\b", re.IGNORECASE)
POLICY_ACTION = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.IGNORECASE)
ALWAYS_TRUE = re.compile(r"\b(?:using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)", re.IGNORECASE)
ONLY_SERVICE = re.compile(r"\bto\s+service_role\b", re.IGNORECASE)
CREATE_FUNCTION = re.compile(r"^\s*create\s+(?:or\s+replace\s+)?function\b", re.IGNORECASE)
SECURITY_DEFINER = re.compile(r"\bsecurity\s+definer\b", re.IGNORECASE)
SET_SEARCH_PATH = re.compile(r"\bset\s+search_path\b", re.IGNORECASE)
DOLLAR_TAG = re.compile(r"\$[A-Za-z_]*\$")
#: A dollar-quoted body or a string, which can hold words that are not options.
BODY_OR_STRING = re.compile(r"(\$[A-Za-z_]*\$).*?\1|'(?:[^']|'')*'", re.DOTALL)
#: Other migrations read to find `enable row level security`: at most this many, this large.
MAX_SIBLINGS = 1000
MAX_SIBLING_BYTES = 2_000_000


def is_supabase_sql(path: Path) -> bool:
    parts = [part.casefold() for part in path.parts[:-1]]
    return path.suffix.casefold() == ".sql" and "supabase" in parts


class SupabaseDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return is_supabase_sql(path)

    def scan(self, source: SourceFile) -> list[Finding]:
        statements = list(_statements(source.text))
        found = []
        created: list[tuple[str, int]] = []
        enabled = set()
        for line, statement in statements:
            table = CREATE_TABLE.match(statement)
            if table:
                name = _table(table.group(1))
                if name is not None:
                    created.append((name, line))
            for match in ENABLE_RLS.finditer(statement):
                enabled.add(_table(match.group(1)))
            if DISABLE_RLS.search(statement):
                found.append(RLS_OFF_RULE.finding(source.path, line))
            if GRANT_ALL_ANON.match(statement):
                found.append(GRANT_ANON_RULE.finding(source.path, line))
            if CREATE_POLICY.match(statement) and _opens_changes(statement):
                found.append(OPEN_POLICY_RULE.finding(source.path, line))
            if CREATE_FUNCTION.match(statement):
                options = BODY_OR_STRING.sub(" ", statement)
                if SECURITY_DEFINER.search(options) and not SET_SEARCH_PATH.search(options):
                    found.append(SEARCH_PATH_RULE.finding(source.path, line))
        missing = [(name, line) for name, line in created if name not in enabled]
        if missing:
            enabled |= _enabled_elsewhere(source.path)
        for name, line in missing:
            if name not in enabled:
                message = f"{NO_RLS_RULE.title}: public.{name}"
                found.append(NO_RLS_RULE.finding(source.path, line, message))
        return sorted(found, key=lambda f: (f.line, f.rule_id))


def _table(qualified: str) -> str | None:
    """The name of a table of the `public` schema, or None for another schema."""
    parts = [part.strip().strip('"') for part in qualified.split(".")]
    if len(parts) == 2 and parts[0].casefold() != "public":
        return None
    return parts[-1].casefold()


def _opens_changes(statement: str) -> bool:
    action = POLICY_ACTION.search(statement)
    kind = action.group(1).casefold() if action else "all"  # without `for`, the policy is for all
    return (
        kind != "select"
        and bool(ALWAYS_TRUE.search(statement))
        and not ONLY_SERVICE.search(statement)
    )


def _enabled_elsewhere(path: Path) -> set[str]:
    """The tables whose row level security another migration of the folder turns on."""
    names: set[str] = set()
    try:
        siblings = sorted(path.parent.glob("*.sql"))[:MAX_SIBLINGS]
    except OSError:
        return names
    for sibling in siblings:
        try:
            if sibling.resolve() == path.resolve():
                continue
            stat = sibling.stat()
        except OSError:
            continue
        if stat.st_size <= MAX_SIBLING_BYTES:
            names |= _enabled_in(str(sibling), stat.st_mtime_ns, stat.st_size)
    return names


@lru_cache(maxsize=256)
def _enabled_in(path: str, mtime_ns: int, size: int) -> frozenset[str]:
    """The tables whose row level security one file turns on; the time and size of the file
    are part of the key, so a changed file is read again."""
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return frozenset()
    names = set()
    for _, statement in _statements(text):
        for match in ENABLE_RLS.finditer(statement):
            name = _table(match.group(1))
            if name is not None:
                names.add(name)
    return frozenset(names)


def _statements(text: str) -> Iterator[tuple[int, str]]:
    """Each SQL statement with the line where it starts, without comments. Strings, quoted
    names and dollar-quoted bodies (`$$ ... $$`) are kept whole."""
    index, start, length = 0, None, len(text)
    line, counted = 1, 0  # the line of `counted`, so each part of the text is counted once
    current: list[str] = []
    while index < length:
        char = text[index]
        if text.startswith("--", index):
            end = text.find("\n", index)
            index = length if end == -1 else end
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            index = length if end == -1 else end + 2
            current.append(" ")
            continue
        if start is None and not char.isspace():
            start = index
        if char in "'\"":
            end = index + 1
            while end < length and text[end] != char:
                end += 2 if text[end] == "\\" and char == "'" else 1
            current.append(text[index : end + 1])
            index = end + 1
            continue
        if char == "$":
            tag = DOLLAR_TAG.match(text, index)
            if tag:
                end = text.find(tag.group(), index + len(tag.group()))
                end = length if end == -1 else end + len(tag.group())
                current.append(text[index:end])
                index = end
                continue
        if char == ";":
            if start is not None:
                line, counted = line + text.count("\n", counted, start), start
                yield line, "".join(current)
            current, start = [], None
            index += 1
            continue
        current.append(char)
        index += 1
    if start is not None and "".join(current).strip():
        yield line + text.count("\n", counted, start), "".join(current)
