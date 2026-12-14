"""Rules for the security rules of Firebase: Firestore, Cloud Storage and the Realtime
Database (#160). Works offline.

The apps of a Firebase project reach the database straight from the browser, with keys that
are in every page, so these rules are the only thing that decides who reads and writes the
data. The tutorials and the "test mode" of the console open everything, and agents copy that.

- ZTG-FB-001 Rules that let anyone change the data (`allow write: if true`, or `allow read`
  without a condition on the whole database), and `".write": true` or a root `".read": true`
  in `database.rules.json`. Reading every file of Cloud Storage is not reported: public
  images are a common choice, and the rules of Storage cannot list the files of others
  unless `list` is allowed too.
- ZTG-FB-002 The "test mode" of the console: everything open until a date.
- ZTG-FB-003 (medium) Any signed-in user can change the whole database
  (`if request.auth != null` as the only condition on `{document=**}`).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "firebase"
CHEAT_SHEET = "Authorization_Cheat_Sheet"


def _rule(rule_id, title, severity, fix_hint) -> Rule:
    return register(
        Rule(rule_id, title, severity, "CWE-862", "A01", fix_hint, CHEAT_SHEET, DETECTOR_NAME)
    )


OPEN_RULE = _rule(
    "ZTG-FB-001",
    "Firebase rules open to everyone",
    Severity.HIGH,
    "allow each action only to the owner of the data, such as "
    "if request.auth != null && request.auth.uid == userId",
)
TEST_MODE_RULE = _rule(
    "ZTG-FB-002",
    "Firebase rules in test mode",
    Severity.HIGH,
    "replace the test mode rules, which open everything until a date, with rules that "
    "check request.auth for each collection",
)
ANY_USER_RULE = _rule(
    "ZTG-FB-003",
    "Any signed-in user can change the whole database",
    Severity.MEDIUM,
    "check that the data belongs to the user (request.auth.uid == userId), not only that "
    "someone signed in",
)

RULES_NAMES = ("firestore.rules", "storage.rules", "database.rules.json")
SERVICE = re.compile(r"\bservice\s+(?:cloud\.firestore|firebase\.storage)\b")
CHANGE_ACTIONS = {"write", "create", "update", "delete"}
#: The part of a path that is the root of the data: `/databases/{database}/documents` in
#: Firestore and `/b/{bucket}/o` in Cloud Storage.
DATA_ROOT = re.compile(r"^/databases/[^/]+/documents|^/b/[^/]+/o")
EVERYTHING = re.compile(r"/\{\w+=\*\*\}")
TOKEN = re.compile(
    r"(?P<match>\bmatch\s+(?P<path>/(?:[^\s{}]|\{[^\s{}]*\})*)\s*\{)"
    r"|(?P<allow>\ballow\s+(?P<actions>\w+(?:\s*,\s*\w+)*)\s*"
    r"(?::\s*if\b(?P<condition>.*?))?\s*(?:;|(?=\n\s*(?:allow|match|function)\b)|(?=\}))"
    r")"
    r"|(?P<open>\{)|(?P<close>\})",
    re.DOTALL,
)
ALWAYS = re.compile(r"\(*\s*true\s*\)*")
UNTIL = re.compile(r"\(*\s*request\.time\s*<\s*timestamp\.\w+\([^()]*\)\s*\)*")
SIGNED_IN = re.compile(
    r"\(*\s*(?:request\.auth(?:\.uid)?\s*!=\s*null|null\s*!=\s*request\.auth(?:\.uid)?)\s*\)*"
)
#: `".read"` or `".write"` with a value, in `database.rules.json`.
JSON_ACCESS = re.compile(r'"\.(read|write)"\s*:\s*(true\b|"(?:[^"\\]|\\.)*")')
JSON_UNTIL = re.compile(r"\s*now\s*<\s*\d+\s*")
JSON_SIGNED_IN = re.compile(r"\s*(?:auth\s*!==?\s*null|null\s*!==?\s*auth)\s*")


def handles_name(name: str) -> bool:
    name = name.casefold()
    return name in RULES_NAMES or name.endswith(".rules")


class FirebaseDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return handles_name(path.name)

    def scan(self, source: SourceFile) -> list[Finding]:
        if source.path.name.casefold().endswith(".json"):
            found = list(self._scan_database(source))
        elif SERVICE.search(source.text):
            found = list(self._scan_rules(source))
        else:
            return []
        return sorted(found, key=lambda f: (f.line, f.rule_id))

    def _scan_rules(self, source: SourceFile) -> Iterator[Finding]:
        for allow in _allows(source.text):
            changes = bool(allow.actions & CHANGE_ACTIONS)
            whole = allow.whole_database and not allow.storage
            condition = allow.condition
            if condition is None or ALWAYS.fullmatch(condition):
                if changes or whole:
                    yield OPEN_RULE.finding(source.path, allow.line, _message(OPEN_RULE, allow))
            elif UNTIL.fullmatch(condition):
                if changes or whole:
                    yield TEST_MODE_RULE.finding(source.path, allow.line)
            elif SIGNED_IN.fullmatch(condition) and changes and allow.whole_database:
                yield ANY_USER_RULE.finding(source.path, allow.line)

    def _scan_database(self, source: SourceFile) -> Iterator[Finding]:
        text = _without_comments(source.text)
        depths = _Depths(text)
        for match in JSON_ACCESS.finditer(text):
            action, value = match.group(1), match.group(2)
            root = depths.at(match.start()) <= 2  # {"rules": {".read": ...}}
            line = text.count("\n", 0, match.start()) + 1
            condition = "true" if value == "true" else value[1:-1]
            if condition.strip() == "true":
                if action == "write" or root:
                    yield OPEN_RULE.finding(source.path, line)
            elif JSON_UNTIL.fullmatch(condition):
                if action == "write" or root:
                    yield TEST_MODE_RULE.finding(source.path, line)
            elif JSON_SIGNED_IN.fullmatch(condition) and action == "write" and root:
                yield ANY_USER_RULE.finding(source.path, line)


@dataclass(frozen=True)
class Allow:
    line: int
    actions: frozenset[str]
    #: The condition after `if`, or None when there is none (always allowed).
    condition: str | None
    #: The rule applies to every document or file (`{document=**}` right below the root).
    whole_database: bool
    #: The rule is for Cloud Storage files, not for a database.
    storage: bool


def _message(rule: Rule, allow: Allow) -> str:
    actions = ", ".join(sorted(allow.actions))
    where = " on the whole database" if allow.whole_database else ""
    return f"{rule.title}: allow {actions}{where}"


def _allows(text: str) -> Iterator[Allow]:
    """Each `allow` statement of a rules file, with the `match` paths around it."""
    text = _without_comments(text, blank_strings=True)
    stack: list[str | None] = []  # a path for `match` blocks, None for other blocks
    for token in TOKEN.finditer(text):
        if token.group("match"):
            stack.append(token.group("path"))
        elif token.group("open"):
            stack.append(None)
        elif token.group("close"):
            if stack:
                stack.pop()
        else:
            path = "".join(part for part in stack if part)
            rest = DATA_ROOT.sub("", path, count=1) if DATA_ROOT.match(path) else None
            condition = token.group("condition")
            yield Allow(
                line=text.count("\n", 0, token.start()) + 1,
                actions=frozenset(re.split(r"\s*,\s*", token.group("actions").casefold())),
                condition=None if condition is None else condition.strip(),
                whole_database=rest is not None and EVERYTHING.fullmatch(rest) is not None,
                storage=path.startswith("/b/"),
            )


def _without_comments(text: str, blank_strings: bool = False) -> str:
    """The text with `//` and `/* */` comments blanked, and also the inside of strings when
    asked; the line breaks stay, so line numbers do not change."""
    out: list[str] = []
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char in "'\"":
            end = index + 1
            while end < length and text[end] not in (char, "\n"):
                end += 2 if text[end] == "\\" else 1
            inside = text[index + 1 : end]
            out.append(
                char + (" " * len(inside) if blank_strings else inside) + text[end : end + 1]
            )
            index = end + 1
        elif text.startswith("//", index):
            end = text.find("\n", index)
            end = length if end == -1 else end
            out.append(" " * (end - index))
            index = end
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            end = length if end == -1 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[index:end]))
            index = end
        else:
            out.append(char)
            index += 1
    return "".join(out)


class _Depths:
    """How many JSON objects are open at a position; the positions are asked in order, so the
    text is read once."""

    def __init__(self, text: str) -> None:
        self.text, self.index, self.depth = text, 0, 0

    def at(self, position: int) -> int:
        text = self.text
        while self.index < position:
            char = text[self.index]
            if char == '"':
                self.index += 1
                while self.index < len(text) and text[self.index] not in '"\n':
                    self.index += 2 if text[self.index] == "\\" else 1
            elif char == "{":
                self.depth += 1
            elif char == "}":
                self.depth -= 1
            self.index += 1
        return self.depth
