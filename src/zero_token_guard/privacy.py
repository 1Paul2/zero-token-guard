"""Never leak what the tool protects.

Rules for the whole project:
- Secrets and personal data found in a file are only ever shown masked (`mask`).
- The message sent to Claude never includes matched values (see `formatter.py`).
- Warnings name a check and an error type, never an error message (see `hook.py`).
- Caches store hashes, and the paths of changed files inside the project, never code (see
  `session.py`). The record of failed checks has only dates, names and error types
  (`failures.py`).
- No user code ever leaves the machine. The only network traffic allowed is package names
  (and versions) sent to public registries, and only from the modules listed in
  `NETWORK_MODULES`; a test enforces it.
"""

from __future__ import annotations

#: Values shorter than this are hidden completely: showing 7 characters of a short value would
#: reveal most of it.
MIN_PARTIAL_LENGTH = 12

MASK = "****"

#: The only modules allowed to use the network, relative to the package folder. They may only
#: send package names and versions (#17 hallucinated packages, #48 known vulnerabilities).
NETWORK_MODULES = frozenset({"detectors/packages/registry.py", "detectors/packages/osv.py"})


def mask(value: str) -> str:
    """Show only the first 4 and last 3 characters: `AKIAIOSFODNN7EXAMPLE` -> `AKIA****PLE`.

    The mask always has the same length, so it does not reveal how long the value is. Short
    values are hidden completely.
    """
    value = value.strip()
    if len(value) < MIN_PARTIAL_LENGTH:
        return MASK
    return f"{value[:4]}{MASK}{value[-3:]}"
