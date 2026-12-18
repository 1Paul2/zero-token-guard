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
PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "passphrase", "passcode"})
#: `password_bytes` is still the password.
FORMAT_WORDS = frozenset({"bytes", "str", "string", "text", "encoded", "raw", "plain"})
#: Names in the code of a protocol that fixes the hash, such as the login of MySQL or HTTP Digest:
#: the password is hashed to answer a server, not to store it.
PROTOCOL_NAME = re.compile(r"scramble|nonce|challenge|realm", re.IGNORECASE)
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_secret_name(name: str) -> bool:
    """`password`, `user_password`, `accessToken`, `SECRET_KEY`: yes. `password_hash`,
    `token_count`, `tokenizer`: no (the last word decides)."""
    words = [w.casefold() for w in WORD.findall(name)]
    if not words:
        return False
    return words[-1] in SECRET_WORDS or tuple(words[-2:]) in SECRET_PAIRS


#: Tokens that are not a secret of the user: the next page of a list, a request to cancel.
OTHER_TOKENS = frozenset(
    {"page", "next", "previous", "prev", "continuation", "sync", "cancel", "csrf", "xsrf", "public"}
)


def is_sent_secret(name: str) -> bool:
    """A field or a header that nobody else may read: `password`, `access_token`, `X-API-Key`,
    `Authorization`. Not `page_token`."""
    words = {word.casefold() for word in WORD.findall(name)}
    if words & OTHER_TOKENS:
        return False
    return name.casefold() == "authorization" or is_secret_name(name)


def is_password_name(name: str) -> bool:
    """`password`, `user_password`, `passwordBytes`: yes. `password_hash`, `token`: no."""
    words = [w.casefold() for w in WORD.findall(name)]
    while len(words) > 1 and words[-1] in FORMAT_WORDS:
        words.pop()
    return bool(words) and words[-1] in PASSWORD_WORDS


#: Functions that decide if someone may go on: `verify_token`, `checkPermission`, `authorize`.
SECURITY_CHECK = re.compile(
    r"_?(?:verify(?:_?(?:token|signature|session|jwt|permissions?|access|password|user|request"
    r"|webhook|credentials))?|authenticate\w*|authori[sz]e\w*"
    r"|(?:check|validate|require|ensure)_?(?:permissions?|access|auth|login|tokens?|signature"
    r"|session|jwt|roles?|admin|password|credentials)\w*)",
    re.IGNORECASE,
)


def is_security_check(name: str) -> bool:
    return SECURITY_CHECK.fullmatch(name) is not None


#: Words in the name of a cookie or a stored value that keeps someone logged in.
SESSION_WORDS = frozenset(
    {"session", "sess", "sessionid", "sid", "token", "jwt", "auth", "refresh", "remember",
     "login", "logged"}
)  # fmt: skip
#: CSRF tokens are meant to be read by the scripts of the page.
CSRF_WORDS = frozenset({"csrf", "xsrf", "csrftoken", "xsrftoken"})


def is_session_name(name: str) -> bool:
    """`session`, `connect.sid`, `access_token`, `authToken`, `sessionid`: yes. `theme`,
    `XSRF-TOKEN`, `csrftoken`, `author`: no."""
    words = {w.casefold() for w in WORD.findall(name)}
    return bool(words & SESSION_WORDS) and not words & CSRF_WORDS


#: The last word of a value that nobody may guess: `reset_token`, `otp`, `csrf_nonce`.
UNGUESSABLE_WORDS = frozenset({"otp", "nonce", "salt", "pin", "passcode", "totp"})
#: A code that proves something: `reset_code`, `verificationCode`, `invite_code`.
CODE_WORDS = frozenset(
    {"reset", "verification", "verify", "confirmation", "confirm", "activation", "invite",
     "invitation", "otp", "login", "auth", "magic", "recovery", "one", "access"}
)  # fmt: skip


def is_unguessable_name(name: str) -> bool:
    """`token`, `reset_token`, `otp`, `session_id`, `verificationCode`, `generate_token`: yes.
    `token_count`, `color`, `key`, `code`: no."""
    words = [w.casefold() for w in WORD.findall(name)]
    if not words:
        return False
    last = words[-1]
    if is_secret_name(name) or last in UNGUESSABLE_WORDS:
        return True
    if last in {"id", "ids"} and len(words) > 1 and words[-2] in {"session", "sess"}:
        return True
    return last in {"code", "link", "url"} and bool(CODE_WORDS & set(words[:-1]))


#: Words of routes that are open on purpose: `/login`, `/signup`, `/webhooks/stripe`, `/health`,
#: and `create_user` (signing up through an API).
OPEN_WORDS = frozenset(
    {"login", "logout", "signin", "signup", "signout", "register", "registration", "webhook",
     "webhooks", "hook", "hooks", "health", "healthz", "healthcheck", "callback", "token",
     "tokens", "reset", "forgot", "oauth", "oauth2", "auth", "authorize", "verify",
     "verification", "confirm", "confirmation", "public", "csrf", "ping", "status", "ready",
     "readiness", "liveness", "metrics", "contact", "subscribe", "unsubscribe", "feedback",
     "invite", "activate", "activation", "password", "session", "sessions", "captcha",
     "refresh", "createuser", "createaccount", "newuser", "newaccount"}
)  # fmt: skip


#: The address that creates a user in a REST API: `/users`, `/api/v1/accounts/`.
SIGN_UP_ADDRESS = re.compile(r"""['"`]?/(?:[\w-]+/)*(?:users|accounts)/?['"`]?(?:\s|$)""")


def is_open_route(text: str) -> bool:
    """A route that is public on purpose, from its address or the name of its handler:
    `/login`, `sign_up`, `/webhooks/stripe`, `createUser`, `/api/users`. `/posts`, `delete_user`,
    `/users/:id`: no."""
    if SIGN_UP_ADDRESS.search(text) and "admin" not in text.casefold():
        return True
    words = [word.casefold() for word in WORD.findall(text)]
    pairs = {first + second for first, second in zip(words, words[1:], strict=False)}
    return bool(OPEN_WORDS & (set(words) | pairs))
