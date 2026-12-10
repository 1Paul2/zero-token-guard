"""Finds the comments, strings, template literals and regex literals of a file."""

from __future__ import annotations

import re

from zero_token_guard.detectors.common.views import Token

#: After these characters a `/` starts a regex literal, not a division.
REGEX_AFTER = set("(,=:[!&|?{};+-*%<>~^")
REGEX_AFTER_WORDS = ("return", "typeof", "case", "do", "else", "in", "of", "void", "yield")
TOKEN_START = re.compile(r"[/'\"`]")


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(text)
    last = ""  # last significant character outside comments
    word_end = 0
    while i < n:
        char = text[i]
        pair = text[i : i + 2]
        if pair == "//":
            end = text.find("\n", i)
            end = n if end < 0 else end
            tokens.append(Token("comment", i, end))
            i = end
        elif pair == "/*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            tokens.append(Token("comment", i, end))
            i = end
        elif char in "'\"":
            end = _string_end(text, i, char)
            tokens.append(Token("string", i, end))
            i, last = end, char
        elif char == "`":
            end = _template_end(text, i)
            tokens.append(Token("template", i, end))
            i, last = end, char
        elif char == "/" and _regex_allowed(text, last, word_end, i):
            end = _regex_end(text, i)
            tokens.append(Token("regex", i, end))
            i, last = end, "/"
        elif char == "/":  # a division
            i, last = i + 1, "/"
        else:
            # Jump to the next character that can start a token, remembering the last
            # significant character before it (needed to tell a regex from a division).
            match = TOKEN_START.search(text, i)
            stop = match.start() if match else n
            segment = text[i:stop].rstrip()
            if segment:
                last = segment[-1]
                if last.isalnum() or last in "_$":
                    word_end = i + len(segment)
            i = stop
    return tokens


def _regex_allowed(text: str, last: str, word_end: int, i: int) -> bool:
    if last == "" or last in REGEX_AFTER:
        return True
    if last.isalnum() or last in "_$":
        start = word_end
        while start > 0 and (text[start - 1].isalnum() or text[start - 1] in "_$"):
            start -= 1
        return text[start:word_end] in REGEX_AFTER_WORDS
    return False


def _string_end(text: str, i: int, quote: str) -> int:
    j = i + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == quote or text[j] == "\n":
            return j + 1
        j += 1
    return len(text)


def _template_end(text: str, i: int) -> int:
    j, depth = i + 1, 0
    while j < len(text):
        char = text[j]
        if char == "\\":
            j += 2
            continue
        if depth == 0:
            if char == "`":
                return j + 1
            if text[j : j + 2] == "${":
                depth, j = 1, j + 2
                continue
        else:
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            elif char in "'\"":
                j = _string_end(text, j, char)
                continue
            elif char == "`":
                j = _template_end(text, j)
                continue
        j += 1
    return len(text)


def _regex_end(text: str, i: int) -> int:
    j, in_class = i + 1, False
    while j < len(text) and text[j] != "\n":
        char = text[j]
        if char == "\\":
            j += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            j += 1
            while j < len(text) and (text[j].isalpha()):
                j += 1  # flags
            return j
        j += 1
    return j
