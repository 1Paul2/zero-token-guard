"""The rules for Python, built on the standard `ast` module.

Working on the syntax tree instead of text means comments, strings that merely mention
`eval`, and parameterized queries are never confused with the real thing.

- `detector.py` walks through the syntax tree and calls the rules.
- `injection.py`, `html.py`, `web.py`, `auth.py`, `access.py`, `crypto.py`, `leaks.py`,
  `models.py` and `system.py` have the rules, grouped by family.
- `context.py` knows where each value comes from, `checks.py` which ones are checked,
  `routes.py` which ones a view receives, and `nodes.py` reads the syntax tree.
- `partial.py` reads a file that has a syntax error.
"""
