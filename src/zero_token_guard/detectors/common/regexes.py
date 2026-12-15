"""Regular expressions that can take forever with some texts (#221).

    ^(\\w+\\s?)*$

The text "aaaa" can be read by this expression in many ways: one word of four letters, two words
of two letters... When the whole text does not match, Python and JavaScript try every one of
them, and each letter more doubles the time. Thirty letters are enough to block a server.

This is decided by reading the expression, without running it. Each character of the expression
is a place, and `follow` says which places can come after it and in how many ways. The
expression is slow when, starting from a place, the same text leads back to it by two different
ways, and something after it can make the match fail.

Expressions with parts that this reader does not know give no answer: conditions inside a
repetition, references to a group, and very large ones.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache

#: The characters that are told apart: the first 256, and one more for all the others.
OTHER = 1 << 256
EVERY = (1 << 257) - 1
MAX_LENGTH = 600
MAX_PLACES = 160
#: `x{2,5}` is read as that many copies of `x`; `x{2,200}` as a repetition without end.
MAX_COPIES = 6
#: So the check takes less than a tenth of a second with any expression.
MAX_STEPS = 100_000


class _UnknownError(Exception):
    """The expression has something that this reader does not know."""


def _mask(characters: str) -> int:
    found = 0
    for character in characters:
        code = ord(character)
        found |= 1 << code if code < 256 else OTHER
    return found


DIGITS = _mask("0123456789")
WORDS = DIGITS | _mask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
SPACES = _mask(" \t\n\r\f\v")
CLASSES = {
    "d": DIGITS, "w": WORDS, "s": SPACES,
    "D": EVERY & ~DIGITS, "W": EVERY & ~WORDS & ~OTHER, "S": EVERY & ~SPACES,
}  # fmt: skip
CONTROL = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "0": "\0"}


@dataclass
class _Part:
    """A piece of the expression. `empty` is True when it accepts the empty text."""

    empty: bool
    first: Counter[int] = field(default_factory=Counter)
    last: Counter[int] = field(default_factory=Counter)


class _Reader:
    """Reads an expression and finds its places (the algorithm of Glushkov), counting in how many
    ways each place follows another."""

    def __init__(self, pattern: str, ignore_case: bool) -> None:
        self.pattern = pattern
        self.ignore_case = ignore_case
        self.position = 0
        self.places: list[int] = []  # the characters that each place accepts
        self.follow: list[Counter[int]] = []
        self.steps = 0  # the work done in `_two_ways`

    # --- reading ------------------------------------------------------------------------------

    def peek(self) -> str:
        return self.pattern[self.position : self.position + 1]

    def take(self, text: str) -> bool:
        if self.pattern.startswith(text, self.position):
            self.position += len(text)
            return True
        return False

    def options(self) -> _Part:
        part = self.sequence()
        while self.take("|"):
            other = self.sequence()
            part = _Part(
                part.empty or other.empty, part.first + other.first, part.last + other.last
            )
        return part

    def sequence(self) -> _Part:
        part = _Part(True)
        while self.peek() not in {"", "|", ")"}:
            part = self.join(part, self.repetition())
        return part

    def repetition(self) -> _Part:
        start = self.position
        part = self.atom()
        limits = self.limits()
        if limits is None:
            return part
        lowest, highest = limits
        if self.peek() == "+":
            raise _UnknownError  # `a++` never goes back
        self.take("?")
        if self.limits() is not None:
            raise _UnknownError
        end = self.position
        many = highest is None or highest > MAX_COPIES
        if many and _has_condition(self.pattern[start:end]):
            raise _UnknownError
        if many:
            self.link(part.last, part.first)
            return _Part(part.empty or lowest == 0, part.first, part.last)
        if highest == 0:
            return _Part(True)
        whole = part if lowest > 0 else _Part(True, part.first, part.last)
        for copy in range(1, highest):
            self.position = start
            another = self.atom()
            self.position = end
            if copy >= lowest:
                another = _Part(True, another.first, another.last)
            whole = self.join(whole, another)
        return whole

    def limits(self) -> tuple[int, int | None] | None:
        """`*`, `+`, `?`, `{2}`, `{2,}` and `{2,5}`; None when there is no repetition."""
        for mark, found in (("*", (0, None)), ("+", (1, None)), ("?", (0, 1))):
            if self.take(mark):
                return found
        if self.peek() != "{":
            return None
        close = self.pattern.find("}", self.position)
        numbers = self.pattern[self.position + 1 : close].split(",") if close != -1 else []
        if len(numbers) not in (1, 2) or not all(n.isdigit() or not n for n in numbers):
            return None
        if not any(numbers):
            return None
        self.position = close + 1
        lowest = int(numbers[0] or 0)
        if len(numbers) == 1:
            return lowest, lowest
        return lowest, int(numbers[1]) if numbers[1] else None

    def atom(self) -> _Part:
        character = self.peek()
        self.position += 1
        if character == "(":
            return self.group()
        if character == "[":
            return self.place(self.characters())
        if character == ".":
            return self.place(EVERY & ~_mask("\n"))
        if character == "^":
            return _Part(True)
        if character == "$":
            return self.end()
        if character == "\\":
            return self.escape()
        if character in "*+?":
            raise _UnknownError
        return self.place(_mask(character))

    def group(self) -> _Part:
        condition = False
        if self.take("?"):
            if self.take(":"):
                pass
            elif self.take("=") or self.take("!") or self.take("<=") or self.take("<!"):
                condition = True
            elif self.take("P<") or self.take("<"):
                self.position = self.pattern.index(">", self.position) + 1
            else:
                raise _UnknownError  # options, references, atomic groups
        before = len(self.places)
        part = self.options()
        if not self.take(")"):
            raise _UnknownError
        if condition:  # what comes next is read again, so a condition adds no place
            del self.places[before:], self.follow[before:]
            return _Part(True)
        return part

    def escape(self) -> _Part:
        character = self.peek()
        if character in {"b", "B", "A"}:
            self.position += 1
            return _Part(True)
        if character in {"Z", "z"}:
            self.position += 1
            return self.end()
        if character.isdigit() and character != "0" or character == "k":
            raise _UnknownError  # what a group found before
        return self.place(self.escaped())

    def escaped(self) -> int:
        """The characters of `\\d`, `\\n`, `\\x41`, `\\.`; the position is after the `\\`."""
        character = self.peek()
        self.position += 1
        if character in CLASSES:
            return CLASSES[character]
        if character in CONTROL:
            return _mask(CONTROL[character])
        size = {"x": 2, "u": 4}.get(character)
        if size:
            digits = self.pattern[self.position : self.position + size]
            self.position += size
            try:
                return _mask(chr(int(digits, 16)))
            except ValueError:
                raise _UnknownError from None
        if not character or character.isalnum():
            raise _UnknownError
        return _mask(character)

    def characters(self) -> int:
        """The inside of `[...]`; the position is after the `[`."""
        negated = self.take("^")
        if self.peek() == "]":
            raise _UnknownError  # a letter in Python, the end of an empty list in JavaScript
        found = 0
        while self.peek() != "]":
            if self.pattern.startswith(("[:", "&&", "--"), self.position):
                raise _UnknownError
            low = self.character()
            after = self.pattern[self.position : self.position + 2]
            # in `[\\w-.]` the `-` is a character
            if after[:1] == "-" and after != "-]" and low.bit_count() == 1:
                self.position += 1
                found |= _between(low, self.character())
            else:
                found |= low
        self.position += 1
        found = self.both_cases(found)
        return EVERY & ~found if negated else found

    def character(self) -> int:
        """One character, or one class such as `\\w`, inside of `[...]`."""
        character = self.peek()
        self.position += 1
        if not character or character == "\\" and self.peek() == "b":
            raise _UnknownError
        return self.escaped() if character == "\\" else _mask(character)

    def both_cases(self, characters: int) -> int:
        if not self.ignore_case:
            return characters
        for code in range(65, 91):
            pair = 1 << code | 1 << (code + 32)
            if characters & pair:
                characters |= pair
        return characters

    # --- places -------------------------------------------------------------------------------

    def place(self, characters: int) -> _Part:
        if len(self.places) >= MAX_PLACES:
            raise _UnknownError
        self.places.append(self.both_cases(characters))
        self.follow.append(Counter())
        place = len(self.places) - 1
        return _Part(False, Counter({place: 1}), Counter({place: 1}))

    def end(self) -> _Part:
        """`$` is a place that no character reaches, so the text can fail there."""
        return self.place(0)

    def join(self, left: _Part, right: _Part) -> _Part:
        self.link(left.last, right.first)
        return _Part(
            left.empty and right.empty,
            left.first + right.first if left.empty else left.first,
            right.last + left.last if right.empty else right.last,
        )

    def link(self, last: Counter[int], first: Counter[int]) -> None:
        for before, ways in last.items():
            for after, more in first.items():
                self.follow[before][after] += ways * more


def _between(low: int, high: int) -> int:
    """The characters of `a-z`, each end with one character."""
    if low.bit_count() != 1 or high.bit_count() != 1 or high < low:
        raise _UnknownError
    return (high << 1) - low


def _has_condition(text: str) -> bool:
    return any(mark in text for mark in ("(?=", "(?!", "(?<=", "(?<!", "\\b", "\\B"))


@lru_cache(maxsize=256)
def is_slow(pattern: str, ignore_case: bool = False, whole: bool = False) -> bool:
    """True when some text makes the expression take a time that doubles with each character.
    `whole` says that the text must match from the start to the end (`re.fullmatch`)."""
    if len(pattern) > MAX_LENGTH or not any(mark in pattern for mark in ("*", "+", "{")):
        return False
    reader = _Reader(f"(?:{pattern})$" if whole else pattern, ignore_case)
    try:
        part = reader.options()
        if reader.position < len(reader.pattern):
            return False  # a `)` without its `(`
        return any(
            _two_ways(reader, place) and not part.last.keys() & _around(reader, place)
            for place in range(len(reader.places))
        )
    except (_UnknownError, ValueError, RecursionError):
        return False


def _around(reader: _Reader, start: int) -> set[int]:
    """The places of the repetitions that `start` is in. When the expression can end in one of
    them, a match is found right away and nothing else is tried."""
    after = _reached(reader.follow, start)
    return {place for place in after if start in _reached(reader.follow, place)}


def _reached(follow: list[Counter[int]], start: int) -> set[int]:
    found: set[int] = set()
    pending = [start]
    while pending:
        for place in follow[pending.pop()]:
            if place not in found:
                found.add(place)
                pending.append(place)
    return found


def _two_ways(reader: _Reader, start: int) -> bool:
    """Two readers start at `start` and read the same text. They can be back at `start` together
    after they were in different places, or after one step that can be made in two ways."""
    seen = {(start, start, False)}
    pending = [(start, start, False)]
    while pending:
        one, two, apart = pending.pop()
        reader.steps += len(reader.follow[one]) * len(reader.follow[two])
        if reader.steps > MAX_STEPS:
            raise _UnknownError
        for next_one, ways in reader.follow[one].items():
            for next_two in reader.follow[two]:
                if not reader.places[next_one] & reader.places[next_two]:
                    continue
                different = apart or next_one != next_two or (one == two and ways > 1)
                if different and next_one == next_two == start:
                    return True
                state = (*sorted((next_one, next_two)), different)
                if state not in seen:
                    seen.add(state)
                    pending.append(state)
    return False
