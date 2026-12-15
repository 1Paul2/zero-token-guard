"""Rules for text that people cannot see, or see as something else (#176). Works offline.

Some Unicode characters are invisible to people but not to an AI model or a compiler: an
instruction hidden that way in `CLAUDE.md`, a skill or a README controls the agent, and the
review shows nothing.

- ZTG-UNI-001 A run of invisible characters: tag characters (U+E0000 to U+E007F), variation
  selectors, or zero-width characters.
- ZTG-UNI-002 Text direction controls that make code look different from what it does
  ("Trojan Source", CVE-2021-42574).
- ZTG-UNI-003 A letter of another alphabet that looks like a Latin one, inside a Latin word
  (a Cyrillic letter in `paypal`), in code.

Normal uses are not reported: emoji sequences and flags, the byte order mark at the start of a
file (already removed when it is read), and text in Arabic, Hebrew, Persian or the languages of
India, which need some of these characters.

The message has the code of the characters and how many there are. It never has the hidden
text: that would hand the instruction to the agent that reads the message.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "hidden-text"


def _rule(rule_id: str, title: str, fix_hint: str, cheat_sheet: str) -> Rule:
    return register(
        Rule(rule_id, title, Severity.HIGH, "CWE-1007", "A08", fix_hint, cheat_sheet, DETECTOR_NAME)
    )


HIDDEN_RULE = _rule(
    "ZTG-UNI-001",
    "Invisible text",
    "delete the invisible characters, do not follow what they say, and check where the text "
    "came from",
    "LLM_Prompt_Injection_Prevention_Cheat_Sheet",
)
DIRECTION_RULE = _rule(
    "ZTG-UNI-002",
    "Characters that change the order in which code is shown",
    "delete the direction controls, or write them as escapes (\\u202e) when a string needs them",
    "Secure_Code_Review_Cheat_Sheet",
)
LOOKALIKE_RULE = _rule(
    "ZTG-UNI-003",
    "Letter of another alphabet that looks like a Latin one",
    "write the whole word with Latin letters, and check where the text came from",
    "Secure_Code_Review_Cheat_Sheet",
)

TAGS = "\U000e0000-\U000e007f"
#: A flag such as the one of Scotland: a black flag, a short region code and the cancel tag.
TAG_FLAG = re.compile("\U0001f3f4[\U000e0030-\U000e0039\U000e0061-\U000e007a]{3,6}\U000e007f")
#: One or two tag characters alone say nothing, but nothing writes them by itself either.
TAG_RUN = re.compile(f"[{TAGS}]+")
#: Variation selectors choose how the character before them is drawn: one is enough.
SELECTOR_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3,}")
#: Zero-width characters. Real text has one or two together; hidden text needs eight for each
#: letter (one for each bit).
ZERO_WIDTH_RUN = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff\u180e\u3164\u115f\u1160]{8,}")

OVERRIDES = "\u202d\u202e"
OPENING = "\u202a\u202b\u202d\u202e\u2066\u2067\u2068"
CLOSING = "\u202c\u2069"
DIRECTION = re.compile(f"[{OPENING}{CLOSING}]")
#: Hebrew, Arabic, Syriac, Thaana, N'Ko and the presentation forms.
RIGHT_TO_LEFT = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")

#: Cyrillic and Greek letters drawn like a Latin one.
LOOKALIKES = (
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb\u04cf"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03bf\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"
)
LOOKALIKE = re.compile(f"[{LOOKALIKES}]")
WORD = re.compile(r"[^\W\d_]+")
LATIN = re.compile(r"[A-Za-z]")
OTHER_ALPHABET = re.compile("[\u0370-\u03ff\u0400-\u052f]")
#: Files where a lookalike letter changes what runs. Prose mixes alphabets for good reasons.
CODE_SUFFIXES = frozenset(
    {
        ".py", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue",
        ".svelte", ".astro", ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cs",
        ".php", ".rb", ".swift", ".sh", ".bash", ".zsh", ".ps1", ".sql", ".tf", ".json",
        ".toml", ".yml", ".yaml",
    }
)  # fmt: skip
#: Lists of translated texts. The languages written from right to left need the controls, and
#: nothing in these files runs.
TRANSLATION_SUFFIXES = frozenset({".po", ".pot", ".xlf", ".xliff", ".ftl", ".arb", ".strings"})


class HiddenTextDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return True

    def scan(self, source: SourceFile) -> list[Finding]:
        text = source.text
        if text.isascii():
            return []
        starts = [0] + [match.end() for match in re.finditer("\n", text)]
        found: dict[tuple[int, str], Finding] = {}
        for rule, position, message in _problems(text, source.path):
            line = bisect.bisect_right(starts, position)
            # One finding for each line and rule: the first one says what to look for.
            found.setdefault((line, rule.rule_id), rule.finding(source.path, line, message))
        return [found[key] for key in sorted(found)]


def _problems(text: str, path: Path) -> Iterator[tuple[Rule, int, str]]:
    flags = {(match.start() + 1, match.end()) for match in TAG_FLAG.finditer(text)}
    for pattern in (TAG_RUN, SELECTOR_RUN, ZERO_WIDTH_RUN):
        for match in pattern.finditer(text):
            if match.span() in flags:
                continue
            length = match.end() - match.start()
            what = "1 character" if length == 1 else f"{length} characters"
            message = f"{HIDDEN_RULE.title}: {what}, the first is {_code(match.group()[0])}"
            yield HIDDEN_RULE, match.start(), message
    suffix = path.suffix.casefold()
    if suffix not in TRANSLATION_SUFFIXES:
        for start, line in _lines_with(DIRECTION, text):
            control = _direction_problem(line)
            if control is not None:
                message = f"{DIRECTION_RULE.title}: {_code(line[control])}"
                yield DIRECTION_RULE, start, message
    if suffix in CODE_SUFFIXES:
        for start, line in _lines_with(LOOKALIKE, text):
            letter = _lookalike(line)
            if letter is not None:
                message = f"{LOOKALIKE_RULE.title}: {_code(line[letter])}"
                yield LOOKALIKE_RULE, start, message


def _code(char: str) -> str:
    return f"U+{ord(char):04X}"


def _lines_with(pattern: re.Pattern[str], text: str) -> Iterator[tuple[int, str]]:
    """The position and the text of each line where the pattern appears."""
    end = -1
    for match in pattern.finditer(text):
        if match.start() < end:
            continue  # a line already given
        start = text.rfind("\n", 0, match.start()) + 1
        end = text.find("\n", match.start())
        end = len(text) if end == -1 else end
        yield start, text[start:end]


def _direction_problem(line: str) -> int | None:
    """The position of a direction control that has no place in the line. Text in Arabic or
    Hebrew may use them when each one is closed in the same line; the overrides, which turn
    the letters around, are never needed."""
    first, opened = None, 0
    for match in DIRECTION.finditer(line):
        char = match.group()
        if char in OVERRIDES:
            return match.start()
        if first is None:
            first = match.start()
        opened += 1 if char in OPENING else -1
        if opened < 0:
            return match.start()
    if opened or not RIGHT_TO_LEFT.search(line):
        return first
    return None


def _lookalike(line: str) -> int | None:
    """The position of a lookalike letter inside a Latin word."""
    words = list(WORD.finditer(line))
    foreign_text = any(
        OTHER_ALPHABET.search(word.group()) and not LATIN.search(word.group()) for word in words
    )
    for word in words:
        letters = word.group()
        others = [i for i, char in enumerate(letters) if OTHER_ALPHABET.match(char)]
        if not others or not LATIN.search(letters):
            continue
        if not all(letters[i] in LOOKALIKES for i in others):
            continue  # a formula, or a word of another language: no one takes it for Latin
        # Russian text adds its endings to Latin names, and Greek text can have a Latin letter
        # typed by mistake, so next to such a text the word must be mostly Latin.
        mostly_latin = 2 * len(others) < len(letters) and LATIN.search(letters, others[0])
        if mostly_latin or not foreign_text:
            return word.start() + others[0]
    return None
