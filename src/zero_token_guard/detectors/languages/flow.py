"""Follows the input of the request through the variables of each function.

The file is read once, from the start to the end. An assignment gives the input to a variable,
or takes it away: after `$id = (int) $_GET['id'];` the variable `$id` is a number. A check in an
`if` (`in_array($name, $allowed)`) also takes it away from there on. A value that goes through
a function counts as checked, unless the function gives back the same text (`trim`).

There are two kinds of values:
- INPUT, what the client of the program wrote;
- TEXT, a parameter of a function that holds text. Nobody knows who writes it, so only the rules
  for queries and commands look at it, and only where a value of a user would be.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from zero_token_guard.detectors.languages.lexer import Code, Syntax

INPUT, TEXT = "input", "text"
#: Input that comes after a value of the program: `BASE + "/users/" + id`. The client does not
#: choose the server of such an address.
LATER_INPUT = "later input"
#: Marks a place where the request is read, while a value is analyzed.
MARK = "\x01"
NOTHING = re.compile(r"(?!)")


@dataclass(frozen=True)
class Language:
    """What the reader has to know about a language. Apart from `input`, the expressions are
    searched in the `live` text of the file, without the constant text of the strings."""

    syntax: Syntax
    #: Where the request is read: `$_GET['id']`.
    input: re.Pattern[str]
    #: `$name = `, with the groups `names` and `op` (`=` or `.=`).
    assign: re.Pattern[str]
    #: The start of a function, up to the `(` of its parameters. The group `name` is empty in
    #: a function without a name, which sees the variables around it.
    function: re.Pattern[str]
    #: The variable of one parameter and its kind, or None if it cannot carry an attack.
    parameter: Callable[[str, str], tuple[str, str] | None]
    #: A word that can be a variable.
    word: re.Pattern[str] = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
    #: Functions that give back the text they get, up to their `(`.
    same_text: re.Pattern[str] = NOTHING
    #: What follows a value when the result is not its text: `.length()`.
    other_value: re.Pattern[str] = NOTHING
    #: `(int)` before a value.
    cast: re.Pattern[str] = NOTHING
    #: A condition, up to its start.
    condition: re.Pattern[str] = re.compile(r"\b(?:if|while|switch)\s*\(")
    #: What a condition says when it decides if a value is accepted.
    check: re.Pattern[str] = NOTHING
    #: `Decode(&order)`: a call that fills a variable with input, in a group whose name starts
    #: with `names`.
    fill: re.Pattern[str] = NOTHING
    #: A line end finishes a statement.
    line_ends: bool = False
    #: The function ends with a word at the same indentation.
    end_word: str = ""


@dataclass(frozen=True)
class Value:
    """A place of an expression that carries input or text."""

    offset: int
    kind: str
    name: str


@dataclass
class State:
    """What the variables hold at one point of the file."""

    names: dict[str, str] = field(default_factory=dict)
    #: Reads of the request that a condition checked: `$_GET['id']`.
    checked: set[str] = field(default_factory=set)
    #: The variables and the reads that each variable comes from.
    sources: dict[str, set[str]] = field(default_factory=dict)

    def copy(self) -> State:
        return State(dict(self.names), set(self.checked), dict(self.sources))


@dataclass(frozen=True)
class Function:
    name: str
    parameters: tuple[tuple[str, str], ...]
    start: int
    end: int


class Flow:
    """The state of the variables at any offset of a file, asked in order."""

    def __init__(self, code: Code, language: Language) -> None:
        self.code, self.language = code, language
        self.state = State()
        self._stack: list[tuple[int, State]] = []
        self._events = sorted(self._changes(), key=lambda event: event[0])
        self._next = 0

    def at(self, offset: int) -> State:
        """Read the file up to `offset`, which cannot go back."""
        while self._next < len(self._events) and self._events[self._next][0] <= offset:
            where, change = self._events[self._next]
            self._next += 1
            self._leave(where)
            change()
        self._leave(offset)
        return self.state

    def _leave(self, offset: int) -> None:
        while self._stack and self._stack[-1][0] <= offset:
            self.state = self._stack.pop()[1]

    def _changes(self) -> Iterator[tuple[int, Callable[[], None]]]:
        live, language = self.code.live, self.language
        for function in functions(self.code, language):
            yield function.start, lambda f=function: self._enter(f)
        for match in language.assign.finditer(live):
            if self.code.string_around(match.start()):
                continue
            end = value_end(self.code, match.end(), language.line_ends)
            yield end, lambda m=match, e=end: self._assign(m, e)
        for match in language.fill.finditer(live):
            yield match.end(), lambda m=match: self._fill(m)
        for match in language.condition.finditer(live):
            end = condition_end(self.code, match, language.line_ends)
            if language.check.search(self.code.text, match.start(), end):
                yield end, lambda m=match, e=end: self._check(m.end(), e)

    def _fill(self, match: re.Match[str]) -> None:
        """`Decode(&order)`: the variable of a group `names...` is input now. With a group
        `source`, only if that value carries input."""
        if match.groupdict().get("source") and not self.values(*match.span("source")):
            return
        for key, name in match.groupdict().items():
            if key.startswith("names") and name:
                self.state.names[name] = INPUT

    def _enter(self, function: Function) -> None:
        self._stack.append((function.end, self.state))
        self.state = State() if function.name else self.state.copy()
        for name, _ in function.parameters:
            self.state.names.pop(name, None)
        self.state.names.update({name: kind for name, kind in function.parameters if kind})

    def _assign(self, match: re.Match[str], end: int) -> None:
        values = self.values(match.end(), end)
        kinds = {value.kind for value in values}
        kind = INPUT if INPUT in kinds else LATER_INPUT if LATER_INPUT in kinds else None
        kind = kind or (TEXT if kinds else None)
        same = self.language.same_text
        if kind == INPUT and not starts_with(self.code, match.end(), values[0].offset, same):
            kind = LATER_INPUT
        names = self.language.word.findall(match.group("names"))
        if self.state.names or kind:
            sources = self._parts(match.end(), end) - set(names)
            self.state.sources.update({name: sources for name in names})
        for name in names:
            if kind:
                if self.state.names.get(name) != INPUT or match.group("op") == "=":
                    self.state.names[name] = kind
            elif match.group("op") in {"=", ":="} and "[" not in match.group():
                self.state.names.pop(name, None)

    def _check(self, start: int, end: int) -> None:
        pending, seen = self._parts(start, end), set()
        while pending:  # what a checked value comes from is checked too
            part = pending.pop()
            seen.add(part)
            self.state.names.pop(part, None)
            pending |= self.state.sources.get(part, set()) - seen
        self.state.checked |= seen

    def _parts(self, start: int, end: int) -> set[str]:
        """The variables and the reads of the request in an expression."""
        reads = {self._read(match) for match in self._reads(start, end)}
        return reads | set(self.language.word.findall(self.code.live[start:end]))

    def _reads(self, start: int, end: int) -> Iterator[re.Match[str]]:
        """Each read of the request that is code, and not a part of a constant text."""
        code = self.code
        for match in self.language.input.finditer(code.text, start, end):
            if code.live[match.start()] == code.text[match.start()]:
                yield match

    def _read(self, match: re.Match[str]) -> str:
        return re.sub(r"\s+", "", self.code.text[match.start() : match.end()])

    def values(self, start: int, end: int) -> list[Value]:
        """The places of an expression that carry something, with the current state."""
        language, state = self.language, self.state
        live = self.code.live[start:end]
        if not live.strip():
            return []
        chars = list(live)
        for match in self._reads(start, end):
            mark = " " if self._read(match) in state.checked else MARK
            chars[match.start() - start : match.end() - start] = mark * len(match.group())
        marked = "".join(chars)
        if MARK not in marked and not state.names:
            return []
        marked = language.cast.sub(lambda m: " " * len(m.group()), marked)
        # `$db->quote($name)` is still a call, so it keeps a name before its `(`.
        marked = language.other_value.sub(lambda m: "_" * len(m.group()), marked)
        marked = language.same_text.sub(lambda m: "+" * len(m.group()), marked)
        marked = _without_conditions(_outside(marked))
        found = [Value(start + m.start(), INPUT, "") for m in re.finditer(f"{MARK}+", marked)]
        if state.names:
            for match in language.word.finditer(marked):
                kind = state.names.get(match.group())
                if kind:
                    found.append(Value(start + match.start(), kind, match.group()))
        return sorted(found, key=lambda value: value.offset)


#: Before the start of an address: nothing, or only `https://`.
NO_SERVER_YET = re.compile(r"[\s'\"]*(?:location\s*:\s*)?(?:[a-z]+://)?[^/?#\s]*\s*", re.IGNORECASE)


# Correccion - Poll: a call that keeps the text, such as URI.create(url), does not count as a value
def starts_with(code: Code, start: int, offset: int, same_text: re.Pattern[str] = NOTHING) -> bool:
    """The value at `offset` is the start of the text, or comes right after `https://`."""
    before = same_text.sub(" ", code.live[start:offset])
    if re.search(r"[A-Za-z_]\w*", before.replace("new", "")):
        return False  # a value of the program comes first, such as its own address
    return NO_SERVER_YET.fullmatch(code.words(start, offset)) is not None


def functions(code: Code, language: Language) -> Iterator[Function]:
    for match in language.function.finditer(code.code):
        bracket = code.code[match.end() - 1] == "("
        close = matching(code.code, match.end()) if bracket else match.end()
        if close is None:
            continue
        parameters = []
        if bracket:
            # The function and what is written right before it: `@GetMapping("/a")`.
            line = max(
                code.code.rfind(";", 0, match.start()), code.code.rfind("}", 0, match.start())
            )
            before = code.text[max(line + 1, match.start() - 400) : match.end()]
            for a, b in split(code.code, match.end(), close):
                found = language.parameter(code.text[a:b].strip(), before)
                if found:
                    parameters.append(found)
        body = _body(code, match, close + bracket, language)
        if body:
            name = (match.groupdict().get("name") or "").strip()
            yield Function(name, tuple(parameters), *body)


def _body(
    code: Code, start: re.Match[str], after: int, language: Language
) -> tuple[int, int] | None:
    if language.end_word:
        line = code.code.rfind("\n", 0, start.start() + 1) + 1
        indent = re.match(r"[ \t]*", code.code[line:]).group()
        end = re.compile(rf"^{indent}{language.end_word}\b", re.MULTILINE).search(code.code, after)
        return (after, end.start()) if end else None
    opening = re.compile(r"=>|[{;]|(?<![=!<>])=(?!=)").search(code.code, after)
    if opening is None or opening.group() == ";":
        return None
    if opening.group() == "{":
        close = matching(code.code, opening.end())
        return opening.end(), len(code.code) if close is None else close
    if re.match(r"\s*\{", code.code[opening.end() : opening.end() + 40]):
        brace = code.code.index("{", opening.end()) + 1
        close = matching(code.code, brace)
        return brace, len(code.code) if close is None else close
    return opening.end(), value_end(code, opening.end(), language.line_ends)


def matching(code: str, i: int) -> int | None:
    """Where the bracket that opens at `i - 1` closes."""
    depth = 0
    for match in _BRACKET.finditer(code, i):
        if match.group() in "([{":
            depth += 1
        elif depth == 0:
            return match.start()
        else:
            depth -= 1
    return None


_BRACKET = re.compile(r"[()\[\]{}]")
_VALUE_END = re.compile(r"[()\[\]{},;\n]")
#: A line that goes on in the next one, and a line that goes on from the one before.
_OPEN_LINE = re.compile(r"(?:[-+*/%=<>&|^,.?:(\[{\\]|\b(?:and|or|not))\s*$")
_NEXT_LINE = re.compile(r"\s*(?:\.\w|\?\.|\+|&&|\|\||\?:|\\)")


def value_end(code: Code, i: int, line_ends: bool, commas: bool = False) -> int:
    """The end of the value that starts at `i`: a `;`, the bracket around it, a line end in the
    languages without `;`, or a comma."""
    depth = 0
    for match in _VALUE_END.finditer(code.code, i):
        char = match.group()
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return match.start()
            depth -= 1
        elif depth == 0 and (char == ";" or (char == "," and commas)):
            return match.start()
        elif depth == 0 and char == "\n" and line_ends:
            before = code.code[i : match.start()]
            if code.string_around(match.start()) or not before.strip():
                continue
            if not _OPEN_LINE.search(before) and not _NEXT_LINE.match(code.code, match.end()):
                return match.start()
    return len(code.code)


def condition_end(code: Code, match: re.Match[str], line_ends: bool) -> int:
    if match.group().endswith("("):
        close = matching(code.code, match.end())
        return len(code.code) if close is None else close
    end = re.compile(r"[{\n]" if line_ends else r"[{;]").search(code.code, match.end())
    return end.start() if end else len(code.code)


def split(code: str, start: int, end: int) -> list[tuple[int, int]]:
    """The span of each value separated by commas."""
    spans, depth, last = [], 0, start
    for match in re.compile(r"[()\[\]{},]").finditer(code, start, end):
        char = match.group()
        if char == ",":
            if depth == 0:
                spans.append((last, match.start()))
                last = match.end()
        else:
            depth += 1 if char in "([{" else -1
    spans.append((last, end))
    return [(a, b) for a, b in spans if code[a:b].strip()]


def _outside(code: str) -> str:
    """The code with the inside of each call and of each `[...]` blanked."""
    out, depth, previous = [], 0, " "
    for char in code:
        if depth:
            depth += 1 if char in "([" else -1 if char in ")]" else 0
            out.append("\n" if char == "\n" else " ")
        elif char == "[" or (char == "(" and (previous.isalnum() or previous in "_$>")):
            depth = 1
            out.append(" ")
        else:
            out.append(char)
        if not char.isspace():
            previous = char
    return "".join(out)


_TERNARY = re.compile(r"(?<![?<])\?(?![?:.>\-\[])")
_COMPARED = re.compile(r"(?:(?<![=!<>\-])[<>]=?(?![<>=])|[!=]==?|&&)(?!>)")
_GROUP = re.compile(r"\(([^()]*)\)")


def _without_conditions(code: str) -> str:
    """`$a == 'x' ? $b : $c` without its condition, and nothing when the value is a yes or no.
    The parts between brackets are read first."""
    while "(" in code:
        shorter = _GROUP.sub(lambda m: f" {_result(m.group(1))} ", code)
        if shorter == code:
            break
        code = shorter
    return _result(code)


def _result(code: str) -> str:
    match = _TERNARY.search(code)
    if match and ":" in code[match.end() :]:
        return " " * match.end() + code[match.end() :]
    if _COMPARED.search(code):
        return " " * len(code)
    return code
