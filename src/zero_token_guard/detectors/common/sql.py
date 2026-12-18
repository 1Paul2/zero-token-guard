"""How a text that holds a query looks like."""

from __future__ import annotations

import re

SQL_START = re.compile(
    r"^\s*(?:SELECT\b[\s\S]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[\s\S]*\bSET\b|DELETE\s+FROM\b"
    r"|REPLACE\s+INTO\b|MERGE\s+INTO\b|DROP\s+(?:TABLE|DATABASE)\b|ALTER\s+TABLE\b"
    r"|CREATE\s+TABLE\b|WITH\s+\w+\s+AS\s*\()",
    re.IGNORECASE,
)
#: A string that starts like a query; the rest of the query may come after the first `+`.
SQL_VERB = re.compile(
    r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|DROP|ALTER|CREATE|WITH)\b", re.IGNORECASE
)
#: Extra evidence required when the SQL keyword is not written in capitals, so prose such as
#: `Select an option from ${list}` is not taken for a query.
SQL_EVIDENCE = re.compile(r"\bwhere\b|=|\*|\bvalues\s*\(", re.IGNORECASE)


def looks_like_sql(body: str) -> bool:
    match = SQL_START.match(body)
    if match is None:
        return False
    verb = match.group(0).split()[0]
    return verb.isupper() or bool(SQL_EVIDENCE.search(body))
