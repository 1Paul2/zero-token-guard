"""Rules for encryption and certificates.

- ZTG-PY-004 TLS certificate checks turned off (`verify=False`, unverified SSL contexts).
- ZTG-PY-023 An SSH client that accepts any server: Paramiko with `AutoAddPolicy` or
  `WarningPolicy`.
- ZTG-PY-030 A token, code or salt made with `random`, whose next values can be guessed from a
  few of them: `token = "".join(random.choice(string.ascii_letters) for _ in range(32))`.
- ZTG-PY-031 Broken or weak encryption: ECB mode, DES, 3DES, RC4, Blowfish and similar ciphers
  of PyCryptodome and `cryptography`, RSA keys under 2048 bits, and TLS before 1.2.
- ZTG-PY-032 An IV or nonce written in the code (`AES.new(key, AES.MODE_CBC, b"0" * 16)`), so
  every message is encrypted with the same one.
- ZTG-PY-033 An encryption key written in the code (`AES.new(b"Sixteen byte key", ...)`).
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.common.names import is_unguessable_name
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of, owner_of
from zero_token_guard.detectors.python.rule import python_rule

TLS_RULE = python_rule(
    "ZTG-PY-004",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep certificate verification on; pass verify='path/to/ca.pem' for a private CA",
    "Transport_Layer_Security_Cheat_Sheet",
)

SSH_RULE = python_rule(
    "ZTG-PY-023",
    "SSH client that accepts any server",
    "CWE-295",
    "A07",
    "use client.load_system_host_keys() with paramiko.RejectPolicy()",
    "Transport_Layer_Security_Cheat_Sheet",
)

RANDOM_RULE = python_rule(
    "ZTG-PY-030",
    "Token made with a predictable generator",
    "CWE-338",
    "A04",
    "use the secrets module: secrets.token_urlsafe(32), or secrets.randbelow for a number",
    "Cryptographic_Storage_Cheat_Sheet",
)

WEAK_RULE = python_rule(
    "ZTG-PY-031",
    "Broken or weak encryption",
    "CWE-327",
    "A04",
    "use AES-GCM or ChaCha20-Poly1305, RSA keys of 2048 bits or more, and TLS 1.2 or later",
    "Cryptographic_Storage_Cheat_Sheet",
)

IV_RULE = python_rule(
    "ZTG-PY-032",
    "Fixed IV or nonce in encryption",
    "CWE-329",
    "A04",
    "make a new IV for each message: os.urandom(16), or os.urandom(12) for GCM",
    "Cryptographic_Storage_Cheat_Sheet",
)

KEY_RULE = python_rule(
    "ZTG-PY-033",
    "Encryption key written in the code",
    "CWE-321",
    "A04",
    "read the key from an environment variable or a key manager, not from the source code",
    "Key_Management_Cheat_Sheet",
)

#: Ciphers that are broken or whose blocks are too small, in PyCryptodome and `cryptography`.
BROKEN_CIPHERS = frozenset(
    {"DES", "DES3", "ARC2", "ARC4", "Blowfish", "CAST", "TripleDES", "IDEA", "CAST5", "SEED"}
)
CIPHER_MODULES = frozenset({"Crypto", "Cryptodome", "cryptography"})
#: `AES.new(key, mode, iv)` in PyCryptodome.
CIPHERS = BROKEN_CIPHERS | {"AES", "ChaCha20", "ChaCha20_Poly1305", "Salsa20", "XChaCha20"}
#: `cryptography`: the modes that take an IV or a nonce, and the classes made with a key.
IV_MODES = frozenset({"CBC", "CTR", "CFB", "CFB8", "OFB", "GCM", "XTS"})
KEY_CLASSES = frozenset(
    {"AES", "AES128", "AES256", "AESGCM", "AESCCM", "AESOCB3", "AESSIV", "ChaCha20",
     "ChaCha20Poly1305", "Camellia", "Fernet"}
)  # fmt: skip
#: Protocols before TLS 1.2, in `ssl` and in `SSL` of pyOpenSSL.
OLD_PROTOCOLS = frozenset(
    {"PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1", "SSLv2_METHOD",
     "SSLv3_METHOD", "TLSv1_METHOD", "TLSv1_1_METHOD"}
)  # fmt: skip
OLD_TLS_VERSIONS = frozenset({"SSLv3", "TLSv1", "TLSv1_1"})
#: Calls that turn fixed text into fixed bytes: `bytes.fromhex("00ff")`, `sha256(b"x")`.
DECODERS = frozenset(
    {"fromhex", "unhexlify", "a2b_hex", "b64decode", "urlsafe_b64decode", "sha256", "sha512",
     "sha1", "md5", "blake2b", "bytes", "bytearray"}
)  # fmt: skip

#: Functions of `random` (and of `numpy.random`) that give numbers or pick from a list.
RANDOM_NUMBERS = frozenset(
    {"random", "randint", "randrange", "getrandbits", "uniform", "randbytes"}
)
RANDOM_PICKS = frozenset({"choice", "choices", "sample", "shuffle"})
#: They accept a server that nobody has seen before, so an attacker can take its place.
OPEN_POLICIES = frozenset({"AutoAddPolicy", "WarningPolicy"})
HTTP_FUNCTIONS = frozenset(
    {
        "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
        "Client", "AsyncClient", "Session", "stream", "urlopen",
    }
)  # fmt: skip


def check_assignment(node: ast.Assign, target: ast.expr, context: Context) -> None:
    if is_unguessable_name(name_of(target)) and _predictable(node.value, context):
        if not context.in_non_production_file():
            context.report(RANDOM_RULE, node)
    # `context.minimum_version = ssl.TLSVersion.TLSv1`
    if name_of(target) == "minimum_version" and owner_of(node.value) == "TLSVersion":
        if name_of(node.value) in OLD_TLS_VERSIONS and not context.in_non_production_file():
            context.report(WEAK_RULE, node)


def check_return(node: ast.Return, context: Context) -> None:
    """`def make_reset_token(): return "".join(random.choice(...))`"""
    function = context.scopes[-1].function
    name = getattr(function, "name", "")
    if name and is_unguessable_name(name) and node.value is not None:
        if _predictable(node.value, context) and not context.in_non_production_file():
            context.report(RANDOM_RULE, node)


def _predictable(node: ast.AST, context: Context) -> bool:
    """A call of `random` that makes a number, or that picks letters: in a game or a test of
    language models, `random.choice(words)` picks something that is not secret."""
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        name, owner = name_of(child.func), owner_of(child.func)
        if owner != "random" and not (owner == "" and "random" in context.modules):
            continue
        if name in RANDOM_NUMBERS:
            return True
        if name in RANDOM_PICKS and child.args and _letters(child.args[0], context):
            return True
    return False


def _letters(node: ast.AST, context: Context) -> bool:
    """`string.ascii_letters + string.digits`, `"0123456789"`, `ALPHABET`."""
    if isinstance(node, ast.Name):
        return any(_letters(value, context) for value in context.values_of(node.id))
    if isinstance(node, ast.BinOp):
        return _letters(node.left, context) or _letters(node.right, context)
    if isinstance(node, ast.Attribute):
        return owner_of(node) == "string" or name_of(node.value) == "string"
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if is_constant(keyword_value(node, "verify"), False) and name in HTTP_FUNCTIONS:
        context.report(TLS_RULE, node)
    elif name == "set_missing_host_key_policy" and node.args:
        policy = node.args[0]
        if name_of(policy.func if isinstance(policy, ast.Call) else policy) in OPEN_POLICIES:
            context.report(SSH_RULE, node)
    elif name == "_create_unverified_context" and owner == "ssl":
        context.report(TLS_RULE, node)
    if context.in_non_production_file():
        return
    if _weak(node, name, owner, context):
        context.report(WEAK_RULE, node)
    key, iv = _key_and_iv(node, name, owner, context)
    if key is not None and _fixed(key, context):
        context.report(KEY_RULE, node)
    if iv is not None and _fixed(iv, context):
        context.report(IV_RULE, node)


def _weak(node: ast.Call, name: str, owner: str, context: Context) -> bool:
    """`ssl.SSLContext(ssl.PROTOCOL_TLSv1)`, `DES.new(...)`, `AES.new(key, AES.MODE_ECB)`,
    `Cipher(algorithms.TripleDES(key), modes.ECB())`, `RSA.generate(1024)`."""
    values = [*node.args, *(keyword.value for keyword in node.keywords)]
    if any(isinstance(value, ast.Attribute) and value.attr in OLD_PROTOCOLS for value in values):
        return True
    if _small_key(node, name, owner):
        return True
    if not context.modules & CIPHER_MODULES:
        return False
    if name == "new":
        # `factory.new(key, factory.MODE_ECB)` inside a library builds other modes with ECB
        return (
            owner in BROKEN_CIPHERS
            or owner in CIPHERS
            and any(
                isinstance(value, ast.Attribute) and value.attr == "MODE_ECB" for value in values
            )
        )
    if owner in {"algorithms", ""} and name in BROKEN_CIPHERS - {"DES", "DES3", "CAST"}:
        return True
    return name == "ECB" and owner in {"modes", ""}


def _small_key(node: ast.Call, name: str, owner: str) -> bool:
    """An RSA or DSA key under 2048 bits, which can be broken today."""
    if (owner, name) in {("RSA", "generate"), ("DSA", "generate"), ("rsa", "newkeys")}:
        size = keyword_value(node, "bits") or (node.args[0] if node.args else None)
    elif name == "generate_private_key" and owner in {"rsa", "dsa"}:
        size = keyword_value(node, "key_size") or (node.args[-1] if node.args else None)
    else:
        return False
    return isinstance(size, ast.Constant) and type(size.value) is int and 0 < size.value < 2048


def _key_and_iv(
    node: ast.Call, name: str, owner: str, context: Context
) -> tuple[ast.expr | None, ast.expr | None]:
    """The key and the IV that a call of PyCryptodome or `cryptography` receives."""
    if not context.modules & CIPHER_MODULES:
        return None, None
    args = node.args
    if name == "new" and owner in CIPHERS:  # AES.new(key, AES.MODE_CBC, iv)
        key = keyword_value(node, "key") or (args[0] if args else None)
        iv = keyword_value(node, "iv") or keyword_value(node, "IV") or keyword_value(node, "nonce")
        return key, iv or (args[2] if len(args) > 2 else None)
    if name in IV_MODES and owner in {"modes", ""}:  # modes.CBC(iv)
        iv = keyword_value(node, "initialization_vector") or keyword_value(node, "nonce")
        return None, iv or (args[0] if args else None)
    if name in KEY_CLASSES and owner in {"algorithms", "aead", "fernet", ""}:
        key = keyword_value(node, "key") or (args[0] if args else None)
        nonce = args[1] if name == "ChaCha20" and len(args) > 1 else None
        return key, nonce
    if name == "encrypt" and len(args) == 3:  # AESGCM(key).encrypt(nonce, data, associated)
        return None, args[0]
    return None, None


def _fixed(node: ast.AST, context: Context, depth: int = 0) -> bool:
    """A value written in the code: `b"0123456789abcdef"`, `b"\\0" * 16`, `bytes(16)`,
    `"key".encode()`, `bytes.fromhex("00ff...")`, or a name that only holds such a value."""
    if depth > 4:
        return False
    if isinstance(node, ast.Constant):
        return isinstance(node.value, bytes | str) and bool(node.value)
    if isinstance(node, ast.Name):
        values = context.values_of(node.id)
        return bool(values) and all(_fixed(value, context, depth + 1) for value in values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return _fixed(node.left, context, depth + 1) and is_constant(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _fixed(node.left, context, depth + 1) and _fixed(node.right, context, depth + 1)
    if not isinstance(node, ast.Call):
        return False
    name = name_of(node.func)
    if name in {"encode", "digest", "hexdigest"} and isinstance(node.func, ast.Attribute):
        return _fixed(node.func.value, context, depth + 1)  # "key".encode()
    if name in {"bytes", "bytearray"} and node.args and is_constant(node.args[0]):
        return type(node.args[0].value) is int or _fixed(node.args[0], context, depth + 1)
    return name in DECODERS and bool(node.args) and _fixed(node.args[0], context, depth + 1)
