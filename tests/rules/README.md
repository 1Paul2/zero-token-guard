# Rule examples

One folder per rule, named after its ID, with at least one vulnerable and one safe example:

```
tests/rules/ZTG-PY-001/vulnerable.py   # must be reported by ZTG-PY-001
tests/rules/ZTG-PY-001/safe.py         # must not be reported by any rule
```

`tests/test_rule_examples.py` runs every enabled detector on these files:

- each `vulnerable*` file must be reported by the rule of its folder;
- each `safe*` file must produce no finding at all, from any rule;
- a registered rule without both kinds of example makes the suite fail.

More than one example of each kind is welcome: `vulnerable-fstring.py`, `safe-orm.py`...
The file extension matters, because detectors choose files by name (`.py`, `.js`, `.env`).
When the whole name matters, write it after an `@`: `vulnerable@package.json` and
`safe@requirements.txt` are scanned as `package.json` and `requirements.txt`. A `+` after the
`@` stands for a folder: `vulnerable@.github+workflows+ci.yml` is scanned as
`.github/workflows/ci.yml`.

Package examples (`ZTG-PKG-*`) never reach the network: `tests/conftest.py` answers for the
registry.

## Fake secrets

The repository must never contain a complete token, so examples write a placeholder such as
`@@GITHUB@@` instead. The test replaces it with a fake value assembled at runtime in
`tests/fakes.py`. Add new fake values there.

These files are examples, not code to run: they are excluded from linting.
