"""Runs the rules of a language: its dangerous calls, its queries and its settings."""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import ClassVar

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.sql import SQL_VERB, looks_like_sql
from zero_token_guard.detectors.languages.flow import (
    INPUT,
    NOTHING,
    TEXT,
    Flow,
    Language,
    Value,
    matching,
    split,
    value_end,
)
from zero_token_guard.detectors.languages.lexer import Code, read
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

#: Where the value can be in the text that is built: anywhere, at the start (an address or a
#: path that the client chooses whole) or after some constant text.
ANYWHERE, AT_START, AFTER_TEXT = "anywhere", "at start", "after text"


def rules_of(detector: str, prefix: str) -> Callable[..., Rule]:
    """`rule(1, title, cwe, owasp, fix_hint, cheat_sheet)` of one language."""

    def rule(number, title, cwe, owasp, fix_hint, cheat_sheet, severity=Severity.HIGH) -> Rule:
        rule_id = f"ZTG-{prefix}-{number:03}"
        return register(Rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet, detector))

    return rule


@dataclass(frozen=True)
class Sink:
    """A call or a statement that is dangerous with some values."""

    rule: Rule
    #: Up to the `(` of the call, or up to the value of a statement (`echo `).
    call: re.Pattern[str]
    #: The argument to look at, or None for all of them.
    argument: int | None = 0
    where: str = ANYWHERE
    #: Also a parameter of the function that holds text, after some constant text.
    with_text: bool = False
    #: What makes the call safe, in its arguments.
    unless: re.Pattern[str] = NOTHING
    #: What the arguments must say.
    only_if: re.Pattern[str] | None = None


@dataclass(frozen=True)
class Setting:
    """A line that is wrong by itself."""

    rule: Rule
    pattern: re.Pattern[str]
    #: Read the constant text of the strings too.
    in_text: bool = False


@dataclass(frozen=True)
class Queries:
    """How a language builds SQL."""

    rule: Rule
    #: The call that fills the places of a text: `sprintf(`.
    formats: re.Pattern[str] = NOTHING
    #: Calls that get a piece of a query: `whereRaw(`.
    pieces: re.Pattern[str] = NOTHING
    #: Calls that add to a text: `sql.append(`, with the group `name`.
    adds: re.Pattern[str] = NOTHING
    #: Text for people, before the string: `throw new Exception(`.
    message: re.Pattern[str] = NOTHING


#: The text right before a value of a user: `WHERE name = '`, `LIKE '%`, `IN (`.
DATA_PLACE = re.compile(
    r"(?:[=<>]\s*|\blike\s+|\bin\s*\(\s*|['\"%]\s*|\bvalues\s*\([^)]*)$", re.IGNORECASE
)
#: Parameters that hold a part of the query and not a value: nobody writes them in a form.
PART_OF_QUERY = re.compile(
    r"table|column|col$|field|schema|prefix|suffix|order|sort|dir$|direction|where|cond|clause|join"
    r"|sql|query|limit|offset|database|^db|index|engine|charset|collat|placeholder|filter|^in$|expr"
    r"|select|criteria|alias|quoted|escaped|sanitized|safe",
    re.IGNORECASE,
)
#: `%s` and the other places of a text with a format.
PLACE = re.compile(r"%(?:%|(?:\d+\$)?[-+ 0#']*[\d.*]*(?P<type>[a-zA-Z]))")
NUMBER_PLACE = frozenset("diufFeEgGxXobc")
#: Before the start of an address: nothing, or only `https://`.
NO_SERVER_YET = re.compile(r"[\s'\"]*(?:location\s*:\s*)?(?:[a-z]+://)?[^/?#\s]*\s*", re.IGNORECASE)


class LanguageDetector(Detector):
    """The rules of one language. Each language says how it is written and what is dangerous."""

    language: ClassVar[Language]
    sinks: ClassVar[tuple[Sink, ...]] = ()
    settings: ClassVar[tuple[Setting, ...]] = ()
    queries: ClassVar[Queries]

    def more(self, code: Code) -> Iterator[tuple[Rule, int]]:
        """The rules of the language that need more than a call or a line."""
        return iter(())

    def scan(self, source: SourceFile) -> list[Finding]:
        code = read(source.text, self.language.syntax, source.path)
        line_starts = [0] + [m.end() for m in re.finditer("\n", source.text)]
        found = {
            (bisect.bisect_right(line_starts, offset), rule.rule_id): rule
            for rule, offset in self._find(code)
        }
        return [rule.finding(source.path, line) for (line, _), rule in sorted(found.items())]

    def _find(self, code: Code) -> Iterator[tuple[Rule, int]]:
        for setting in self.settings:
            for match in setting.pattern.finditer(code.text if setting.in_text else code.code):
                around = code.string_around(match.start())
                if around is None or around.start == match.start():
                    yield setting.rule, match.start()
        yield from self.more(code)
        steps: list[tuple[int, int, Callable[[], bool], Rule]] = []
        flow = Flow(code, self.language)
        for sink in self.sinks:
            for match in sink.call.finditer(code.code):
                steps.append(
                    (
                        match.end(),
                        match.start(),
                        lambda s=sink, m=match: _is_hit(flow, s, m),
                        sink.rule,
                    )
                )
        known: set[str] = set()
        for offset, check in self._query_steps(flow, known):
            steps.append((offset, offset, check, self.queries.rule))
        steps.sort(key=lambda step: step[0])
        for offset, start, check, rule in steps:
            flow.at(offset)
            if check():
                yield rule, start

    # --- SQL ------------------------------------------------------------------------------------

    def _query_steps(self, flow: Flow, known: set[str]) -> Iterator[tuple[int, Callable[[], bool]]]:
        """Each place where a query is built. `known` are the variables that hold one."""
        code, queries = flow.code, self.queries
        for string in code.strings:
            if SQL_VERB.match(code.text[string.inside[0] : string.inside[0] + 200]):
                yield string.start, lambda s=string: self._starts_query(flow, s.start, known)
        for match in queries.pieces.finditer(code.code):
            yield match.end(), lambda m=match: self._piece(flow, m.end())
        for match in queries.adds.finditer(code.code):
            yield (
                match.end(),
                lambda m=match: m.group("name") in known and self._piece(flow, m.end()),
            )
        for match in self.language.assign.finditer(code.live):
            yield match.end(), lambda m=match: self._added(flow, m, known)

    def _starts_query(self, flow: Flow, start: int, known: set[str]) -> bool:
        code = flow.code
        before = code.code[max(0, start - 200) : start].rstrip()
        if self.queries.message.search(before):
            return False
        formatted = self.queries.formats.search(before)
        if formatted:
            end = matching(code.code, start)
            end = len(code.code) if end is None else end
        else:
            end = value_end(code, start, self.language.line_ends, commas=True)
        if not looks_like_sql(code.words(start, end)):
            return False
        line = code.code[code.code.rfind("\n", 0, start) + 1 : start]
        name = re.search(r"([\w$]+)[^=\w]*(?:\w+\s*)?(?::?=|:)\s*[^=;]*$", line)
        if name:
            known.add(name.group(1))
        return self._has_value(flow, start, end, bool(formatted))

    def _piece(self, flow: Flow, start: int) -> bool:
        """The text of a call that gets a part of a query is built with a value."""
        end = value_end(flow.code, start, self.language.line_ends, commas=True)
        return self._has_value(flow, start, end, False)

    def _added(self, flow: Flow, match: re.Match[str], known: set[str]) -> bool:
        """`$sql .= " AND name = '$name'"`."""
        names = self.language.word.findall(match.group("names"))
        if not known & set(names):
            return False
        end = value_end(flow.code, match.end(), self.language.line_ends)
        value = flow.code.code[match.end() : end]
        if match.group("op") in {"=", ":="} and not known & set(self.language.word.findall(value)):
            return False  # a new text: if it is a query, its first string says it
        return bool(flow.code.strings_in(match.end(), end)) and self._has_value(
            flow, match.end(), end, False
        )

    def _has_value(self, flow: Flow, start: int, end: int, formatted: bool) -> bool:
        code = flow.code
        if formatted:
            spans = split(code.code, start, end)
            places = [m for m in PLACE.finditer(code.text, *spans[0]) if m.group("type")]
            for place, span in zip(places, spans[1:], strict=False):
                if place.group("type") in NUMBER_PLACE:
                    continue
                before = code.text[spans[0][0] + 1 : place.start()]
                if any(_is_data(code, value, before) for value in flow.values(*span)):
                    return True
            end = spans[0][1]
        return any(
            _is_data(code, value, _text_before(code, start, value.offset))
            for value in flow.values(start, end)
        )


def _is_data(code: Code, value: Value, before: str) -> bool:
    if value.kind == INPUT:
        return True
    if for_development(code.path):  # the functions of the tests get their own values
        return False
    return not PART_OF_QUERY.search(value.name) and bool(DATA_PLACE.search(before))


def _text_before(code: Code, start: int, offset: int) -> str:
    """The constant text that comes right before a value of an expression."""
    around = code.string_around(offset)
    if around is not None:
        first = around.inside[0]
        for _, b in around.holes:
            if b <= offset:
                first = b
        hole = next((a for a, b in around.holes if a <= offset < b), offset)
        return code.text[first:hole]
    strings = code.strings_in(start, offset)
    if not strings or re.search(r"[^\s.+&(]", code.code[strings[-1].end : offset]):
        return ""
    last = strings[-1]
    return code.text[last.holes[-1][1] if last.holes else last.inside[0] : last.inside[1]]


def _is_hit(flow: Flow, sink: Sink, match: re.Match[str]) -> bool:
    code, language = flow.code, flow.language
    start = match.end()
    if match.group() == "`":  # a command between back quotes
        string = code.string_around(match.start())
        if string is None or string.start != match.start():
            return False
        spans, arguments = [string.inside], code.text[slice(*string.inside)]
    elif match.group().endswith("("):
        close = matching(code.code, start)
        if close is None:
            return False
        spans = split(code.code, start, close)
        arguments = code.text[start:close]
    else:
        end = value_end(code, start, language.line_ends)
        spans, arguments = [(start, end)], code.text[start:end]
    if sink.unless.search(arguments) or (sink.only_if and not sink.only_if.search(arguments)):
        return False
    if sink.argument is not None:
        spans = spans[sink.argument : sink.argument + 1]
    for a, b in spans:
        for value in flow.values(a, b):
            if value.kind == TEXT:
                if not sink.with_text or PART_OF_COMMAND.search(value.name):
                    continue
                if for_development(code.path):
                    continue
                if not _text_before(code, a, value.offset).strip():
                    continue
            elif sink.where == AT_START and not _at_start(code, a, value.offset):
                continue
            elif sink.where == AFTER_TEXT and not code.words(a, value.offset).strip():
                continue
            return True
    return False


#: Parameters that hold the command itself: the function runs what the program asks for.
PART_OF_COMMAND = re.compile(
    r"cmd|command|bin|exec|script|program|option|flag|arg|param|path$|tool", re.IGNORECASE
)


def _at_start(code: Code, start: int, offset: int) -> bool:
    """No server is written before the value: `$_GET['url']`, `"https://" . $_GET['host']`."""
    if re.search(r"[A-Za-z_]\w*", code.live[start:offset].replace("new", "")):
        return False  # a value of the program comes first, such as its own address
    return NO_SERVER_YET.fullmatch(code.words(start, offset)) is not None
