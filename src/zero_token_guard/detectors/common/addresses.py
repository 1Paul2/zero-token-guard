"""Addresses that send their data without encryption (#212)."""

from __future__ import annotations

import ipaddress
import re

#: `http://api.example.com/login`, `http://user:pass@api.example.com`.
PLAIN_HTTP = re.compile(
    r"http://(?P<user>[^/?#\s@]*@)?(?P<host>\[[^\]\s]*\]|[^/:?#\s]+)", re.IGNORECASE
)
#: Ends of names that only exist inside a computer, a home or a company.
INSIDE = frozenset(
    {"local", "localhost", "internal", "lan", "home", "corp", "intranet", "private", "test",
     "invalid", "arpa", "cluster", "svc", "onion"}
)  # fmt: skip
#: Addresses that are only names, such as the namespaces of XML and JSON-LD.
NAMES = re.compile(r"(?:^|\.)(?:w3\.org|schema\.org|xmlsoap\.org|openxmlformats\.org|purl\.org)$")


def is_public_host(host: str) -> bool:
    """A host on the internet. Not the same computer, a private address, or a name without a dot
    (another container)."""
    host = host.strip("[]").casefold().rstrip(".")
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    if not re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", host) or host == "host.docker.internal":
        return False
    return host.rpartition(".")[2] not in INSIDE and not NAMES.search(host)


def is_plain_http(text: str) -> bool:
    """The text starts with `http://` and the name of a host on the internet."""
    match = PLAIN_HTTP.match(text.strip())
    return match is not None and is_public_host(match.group("host"))


def has_password(text: str) -> bool:
    """`http://user:pass@api.example.com`"""
    match = PLAIN_HTTP.match(text.strip())
    return match is not None and ":" in (match.group("user") or "")
