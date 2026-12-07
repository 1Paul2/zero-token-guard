# Examples

Small files with intentional problems, for demos and manual tests. Try them:

```bash
zero-token-guard scan examples/
```

| File | Problem | Expected finding |
|---|---|---|
| `sql_injection.py` | User input inside an SQL string | `ZTG-PY-001` SQL injection |
| `hardcoded_key.py` | An API key and a password written in the code | `ZTG-SEC-020` (twice) |
| `personal_data.py` | A personal email and an ID number in test data | `ZTG-PII-001`, `ZTG-PII-004` |
| `requirements.txt` | A package that does not exist on PyPI, and an old version with known vulnerabilities | `ZTG-PKG-001`, `ZTG-PKG-004` (need internet) |

Each flagged line ends with an `expected:` comment, and a test (`tests/test_examples.py`)
checks that the scan reports exactly those findings and nothing else. Every file also says,
at the top, how to fix the problem.

Every secret and personal value here is fake:

- The key and the password match no provider. AWS's documented example key
  (`AKIAIOSFODNN7EXAMPLE`) is not used: the guard knows it is an example and never reports
  it. A value that matched a real provider's format could also be blocked by GitHub's push
  protection.
- The email address does not belong to anyone, and the DNI is the number usually shown as an
  example.
- `flask-secure-sessions-helper` does not exist on PyPI. Never install it: an invented name
  like this one is exactly what an attacker could register.
