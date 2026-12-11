"""The rules for JavaScript and TypeScript.

There is no JS parser in the standard library, so they use a small lexer (`lexer.py`), the two
views of the file that it makes possible (`common/views.py`) and careful regular expressions.

- `detector.py` reads the file and calls the rules.
- `injection.py`, `sql.py`, `objects.py`, `web.py`, `redirects.py`, `auth.py`, `access.py`,
  `crypto.py`, `leaks.py` and `system.py` have the rules, grouped by family.
- `request.py` knows which values come from the request, and `values.py` reads one value.

Known limits of the approach:
- Values are not followed through variables: `const q = `SELECT ${id}`; db.query(q)` is
  caught (the template itself is SQL), but `exec(cmd)` with `cmd` built elsewhere is not.
- Telling a regex literal from a division uses the previous character, as most simple
  lexers do; unusual code (a regex right after `)`) can confuse it for the rest of a line.
- Nested template literals inside `${...}` are followed one level deep.
- JSX text is treated as code, so a word such as `eval(` inside JSX text could match.
"""
