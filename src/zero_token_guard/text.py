"""Tell text files from binary ones, and decode them (issue #195).

Almost every source file is UTF-8. Windows PowerShell 5.1 writes UTF-16 with `>` and `Out-File`,
and half of the bytes of an English text in UTF-16 are zero, which is also the usual sign of a
binary file. The byte order mark at the start tells them apart.
"""

from __future__ import annotations

import codecs

#: The byte order marks of UTF-16, and how to decode what comes after them.
UTF_16 = {codecs.BOM_UTF16_LE: "utf-16-le", codecs.BOM_UTF16_BE: "utf-16-be"}


def is_binary(start: bytes) -> bool:
    """Whether a file that starts with these bytes is not text: it has a zero character."""
    if b"\x00" not in start:
        return False
    encoding = UTF_16.get(start[:2])
    if encoding is None:
        return True
    # Some binary files start with the same two bytes. They have zeros in the decoded text too.
    return "\x00" in start[2:].decode(encoding, errors="replace")


def decode_source(data: bytes) -> str:
    """The text of a file. The byte order mark at the start (added by some Windows programs) is
    removed: left in, the Python rules could not parse the file and skipped it."""
    encoding = UTF_16.get(data[:2])
    if encoding is not None:
        return data[2:].decode(encoding, errors="replace")
    return data.decode("utf-8-sig", errors="replace")
