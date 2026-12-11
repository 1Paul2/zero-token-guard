"""Rules for encryption and certificates.

- ZTG-JS-005 TLS checks off: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- ZTG-JS-025 A token, code or salt made with `Math.random()`, whose next values can be guessed
  from a few of them.
- ZTG-JS-026 Broken or weak encryption: ECB mode, DES, 3DES, RC4 and Blowfish in `crypto`,
  CryptoJS and node-forge, `crypto.createCipher` (no IV), RSA keys under 2048 bits, and TLS
  before 1.2.
- ZTG-JS-027 An IV or nonce written in the code (`Buffer.alloc(16)`, `new Uint8Array(12)`), so
  every message is encrypted with the same one.
- ZTG-JS-028 An encryption key or passphrase written in the code.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_unguessable_name
from zero_token_guard.detectors.common.views import Views, call_arguments, split_values
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.rules import Rule

TLS_RULE = js_rule(
    "ZTG-JS-005",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep rejectUnauthorized: true; pass a private CA with the ca option instead",
    "Transport_Layer_Security_Cheat_Sheet",
)

RANDOM_RULE = js_rule(
    "ZTG-JS-025",
    "Token made with a predictable generator",
    "CWE-338",
    "A04",
    "use crypto.randomUUID(), or crypto.randomBytes(32).toString('base64url')",
    "Cryptographic_Storage_Cheat_Sheet",
)

WEAK_RULE = js_rule(
    "ZTG-JS-026",
    "Broken or weak encryption",
    "CWE-327",
    "A04",
    "use aes-256-gcm with a random IV, RSA keys of 2048 bits or more, and TLS 1.2 or later",
    "Cryptographic_Storage_Cheat_Sheet",
)

IV_RULE = js_rule(
    "ZTG-JS-027",
    "Fixed IV or nonce in encryption",
    "CWE-329",
    "A04",
    "make a new IV for each message: crypto.randomBytes(12) for GCM, randomBytes(16) for CBC",
    "Cryptographic_Storage_Cheat_Sheet",
)

KEY_RULE = js_rule(
    "ZTG-JS-028",
    "Encryption key written in the code",
    "CWE-321",
    "A04",
    "read the key from an environment variable or a key manager, not from the source code",
    "Key_Management_Cheat_Sheet",
)

#: `createCipheriv('aes-128-ecb', ...)`, `createCipheriv('des-ede3-cbc', ...)`, and the same
#: names in node-forge (`forge.cipher.createCipher('DES-CBC', key)`).
WEAK_CIPHER = re.compile(
    r"""\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*(['"`])"""
    r"(?:[\w-]*-ecb|des(?:-[\w-]+)?|des3|3des(?:-[\w-]+)?|rc[24](?:-[\w-]+)?|bf(?:-[\w-]+)?"
    r"|blowfish|idea(?:-[\w-]+)?|cast5?(?:-[\w-]+)?)\1",
    re.IGNORECASE,
)
WEAK_CALL = re.compile(
    # `crypto.createCipher`: no IV, and a key made with one round of MD5 (Node.js 22 removed it)
    r"(?<![\w$])crypto\s*\.\s*create(?:Cipher|Decipher)\s*\("
    r"|\bCryptoJS\s*\.\s*(?:(?:DES|TripleDES|RC4|RC4Drop)\s*\.\s*(?:en|de)crypt\b|mode\s*\.\s*ECB\b(?!\s*=[^=]))"
)
SMALL_KEY = re.compile(
    r"\bmodulusLength\s*:\s*(\d+)"
    r"|\brsa\s*\.\s*generateKeyPair(?:Sync)?\s*\(\s*(?:\{\s*bits\s*:\s*)?(\d+)"
    r"|\bnew\s+NodeRSA\s*\(\s*\{\s*b\s*:\s*(\d+)"
)
OLD_TLS = re.compile(
    r"""(?:\bminVersion\s*:|\bDEFAULT_MIN_VERSION\s*=)\s*(['"`])(?:SSLv3|TLSv1(?:\.1)?)\1"""
    r"""|\bsecureProtocol\s*:\s*(['"`])(?:SSLv[23]|TLSv1(?:_1)?)_(?:client_|server_)?method\2"""
)
CRYPTOJS_CALL = r"\bCryptoJS\s*\.\s*(?:AES|DES|TripleDES|Rabbit|RC4)\s*\.\s*(?:en|de)crypt\("
#: Calls whose arguments carry a key and an IV, with their positions.
KEY_CALLS = (
    (re.compile(r"\bcreate(?:Cipher|Decipher)iv\s*\("), 1, 2),
    (re.compile(CRYPTOJS_CALL), 1, None),
    (re.compile(r"\bsubtle\s*\.\s*importKey\s*\("), 1, None),
)  # fmt: skip
#: `{ iv: ... }` in the options of CryptoJS and of `crypto.subtle.encrypt`.
IV_OPTION = re.compile(r"(?<![\w$.])(?:iv|counter|nonce)\s*:\s*")
OPTION_CALLS = re.compile(
    r"\bCryptoJS\s*\.\s*\w+\s*\.\s*(?:en|de)crypt\s*\(|\bsubtle\s*\.\s*(?:en|de)crypt\s*\("
)
LITERAL = r"""(?:'[^'\n]*'|"[^"\n]*"|`[^`$]*`)"""
BYTES = r"(?:\d+|\[[\dxXa-fA-F\s,]*\])"
#: A value written in the code: a string, `Buffer.alloc(16)`, `Buffer.from('...')`,
#: `new Uint8Array(12)`, `CryptoJS.enc.Utf8.parse('...')`, or a key derived from a fixed text.
FIXED = re.compile(
    rf"{LITERAL}"
    rf"|Buffer\s*\.\s*(?:alloc|from)\s*\(\s*(?:{BYTES}|{LITERAL})\s*(?:,\s*(?:\d+|{LITERAL})\s*)?\)"
    rf"|new\s+Uint8Array\s*\(\s*{BYTES}\s*\)"
    rf"|CryptoJS\s*\.\s*enc\s*\.\s*\w+\s*\.\s*parse\s*\(\s*{LITERAL}\s*\)"
    rf"|(?:crypto\s*\.\s*)?(?:scrypt|pbkdf2)Sync\s*\(\s*{LITERAL}[^;]*\)"
    rf"|(?:crypto\s*\.\s*)?createHash\s*\([^()]*\)\s*\.\s*update\s*\(\s*{LITERAL}\s*\)"
    rf"\s*\.\s*digest\s*\([^()]*\)",
    re.DOTALL,
)
NAME = re.compile(r"(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)")
MATH_RANDOM = re.compile(r"(?<![\w$.])Math\s*\.\s*random\s*\(")
#: What the statement gives its value to: `const token =`, `this.resetCode =`, `otp:`.
TARGET = re.compile(
    r"(?:^|[;{}(,\n])\s*(?:(?:export\s+)?(?:const|let|var)\s+)?(?:[\w$]+\s*\.\s*)*"
    r"(?P<name>[\w$]+)\s*(?::\s*[\w$<>\[\]]+\s*)?[:=](?![=>])[^;{}]*$"
)
RETURN = re.compile(r"(?:^|[;{}\n])\s*return\b[^;{}]*$")
#: `function resetToken(`, `const makeOtp = (`, `generateToken() {`.
FUNCTION_NAME = re.compile(
    r"(?:\bfunction\s+(?P<a>[\w$]+)\s*\(|\b(?P<b>[\w$]+)\s*=\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>)"
    r"|^\s*(?:async\s+)?(?P<c>[\w$]+)\s*\([^()]*\)\s*\{)",
    re.MULTILINE,
)
TLS_OFF = re.compile(
    r"\brejectUnauthorized\s*:\s*false\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED=0"
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in TLS_OFF.finditer(views.text):
        yield TLS_RULE, match.start()
    if for_development(views.path):
        return
    for match in MATH_RANDOM.finditer(views.code):
        if _gives_a_secret(views.code, match.start()):
            yield RANDOM_RULE, match.start()
    yield from _weak(views)
    yield from _fixed_values(views)


def _in_code(views: Views, position: int) -> bool:
    """The match starts in the code, not inside a string."""
    return not views.code[position].isspace()


def _weak(views: Views) -> Iterator[tuple[Rule, int]]:
    for pattern in (WEAK_CIPHER, WEAK_CALL, OLD_TLS):
        for match in pattern.finditer(views.text):
            if _in_code(views, match.start()):
                yield WEAK_RULE, match.start()
    for match in SMALL_KEY.finditer(views.text):
        size = int(next(group for group in match.groups() if group))
        if 0 < size < 2048 and _in_code(views, match.start()):
            yield WEAK_RULE, match.start()


def _fixed_values(views: Views) -> Iterator[tuple[Rule, int]]:
    for pattern, key_at, iv_at in KEY_CALLS:
        for match in pattern.finditer(views.text):
            values = _arguments(views, match.end())
            if not _in_code(views, match.start()):
                continue
            if len(values) > key_at and _fixed(views, values[key_at]):
                yield KEY_RULE, match.start()
            if iv_at is not None and len(values) > iv_at and _fixed(views, values[iv_at]):
                yield IV_RULE, match.start()
    for match in OPTION_CALLS.finditer(views.text):
        span = call_arguments(views, match.end())
        if span is None or not _in_code(views, match.start()):
            continue
        for option in IV_OPTION.finditer(views.text, *span):
            if _fixed(views, views.text[option.end() : _value_end(views, option.end(), span[1])]):
                yield IV_RULE, match.start()


def _arguments(views: Views, start: int) -> list[str]:
    span = call_arguments(views, start)
    if span is None:
        return []
    return [views.text[a:b] for a, b in split_values(views, *span)]


def _value_end(views: Views, start: int, end: int) -> int:
    """Where the value of an option ends: its comma, or the `}` of the object."""
    depth = 0
    for j in range(start, end):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif char == "," and depth == 0:
            return j
    return end


def _fixed(views: Views, value: str, depth: int = 0) -> bool:
    """The value is written in the code, or is a name that only holds such a value."""
    value = value.strip()
    if FIXED.fullmatch(value):
        return True
    name = NAME.fullmatch(value)
    if name is None or depth > 1:
        return False
    declaration = re.compile(
        r"(?:\b(?:const|let|var|readonly|static|private|public|protected)\s+|\bthis\s*\.\s*)"
        rf"{re.escape(name.group(1))}\s*(?::[^=;\n]+)?=(?![=>])\s*([^;\n]+)"
    )
    values = [m.group(1).rstrip(" ,") for m in declaration.finditer(views.text)]
    return bool(values) and all(_fixed(views, v, depth + 1) for v in values)


def _gives_a_secret(code: str, position: int) -> bool:
    """The statement keeps the value in a name like `token`, or returns it from a function with
    such a name. Colors, delays, games and React keys have other names."""
    before = code[max(0, position - 300) : position]
    target = TARGET.search(before)
    if target:
        return is_unguessable_name(target.group("name"))
    if not RETURN.search(before) and not before.rstrip().endswith("=>"):
        return False
    names = [
        m.group("a") or m.group("b") or m.group("c")
        for m in FUNCTION_NAME.finditer(code, 0, position)
    ]
    return bool(names) and is_unguessable_name(names[-1])
