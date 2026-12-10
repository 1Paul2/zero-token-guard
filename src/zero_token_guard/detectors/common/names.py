"""Names of variables that hold a secret."""

from __future__ import annotations

import re

#: The last word of a name that holds a secret: `password`, `user.password`, `access_token`.
SECRET_WORDS = frozenset(
    {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential",
     "credentials"}
)  # fmt: skip
#: Two-word endings that hold a secret: `api_key`, `SECRET_KEY`, `privateKey`.
SECRET_PAIRS = frozenset({("api", "key"), ("secret", "key"), ("private", "key"), ("access", "key")})
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_secret_name(name: str) -> bool:
    """`password`, `user_password`, `accessToken`, `SECRET_KEY`: yes. `password_hash`,
    `token_count`, `tokenizer`: no (the last word decides)."""
    words = [w.casefold() for w in WORD.findall(name)]
    if not words:
        return False
    return words[-1] in SECRET_WORDS or tuple(words[-2:]) in SECRET_PAIRS
