# Contributing to zero-token-guard

Thanks for helping! This guide gets you from a fresh clone to running the tests, and explains
the few rules every change must follow. The full design is in
[PROJECT_BRIEF.md](PROJECT_BRIEF.md).

## Pick a task

- Every task is an [issue](https://github.com/1Paul2/zero-token-guard/issues), grouped by
  [milestone](https://github.com/1Paul2/zero-token-guard/milestones). Issues labeled
  `good first issue` are small and self-contained.
- **Comment on the issue before you start**, so two people do not work on the same thing.
- One issue per pull request. Each issue has a "Done when" checklist: the pull request is ready
  when every box can be ticked.
- Ideas and questions that are not a concrete task yet go to
  [Discussions](https://github.com/1Paul2/zero-token-guard/discussions).

## Set up the project

You need **Python 3.11 or newer** and git.

```bash
git clone https://github.com/1Paul2/zero-token-guard.git
cd zero-token-guard
python -m venv .venv
```

Activate the virtual environment:

| System | Command |
|---|---|
| Windows (PowerShell) | `.venv\Scripts\Activate.ps1` |
| Windows (cmd) | `.venv\Scripts\activate.bat` |
| macOS / Linux | `source .venv/bin/activate` |

> On Windows, if PowerShell refuses to run the script, allow it for your user once with
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

Install the project in editable mode with the development tools:

```bash
python -m pip install -e ".[dev]"
```

Check that it works:

```bash
zero-token-guard --version
```

## Run the checks

These are the same checks the CI runs on Windows, macOS and Linux:

```bash
ruff check .            # lint
ruff format --check .   # formatting (run `ruff format .` to fix it)
pytest --cov            # tests, with the coverage of every module
```

A pull request is only merged when all three pass. The tests fail when coverage drops below
85% (set in `pyproject.toml`; today it is about 95%, branches included). New code comes
with its tests, so the number should only go up.

Changes to the hook, the installer or the message Claude receives should also pass
[docs/e2e-checklist.md](docs/e2e-checklist.md), a short test in a real Claude Code session.
Add your result to the table at the end of that page, especially on macOS or Linux.
`python scripts/e2e_check.py --fake-model` runs it for free, without an account.

## Make a change

1. Update your copy of `dev` and create a branch from it, named after the issue, for example
   `feat/15-secrets-detector` or `docs/38-rules-page`.
2. Make small commits. The first line says what the commit does ("Add the secrets detector");
   the body explains what was wrong before and what the change does now.
3. Open the pull request **against `dev`** (never against `main`), fill in the template and
   write `Closes #N` with the issue number.

## Rules every change must follow

- **Standard library only.** The core must not add runtime dependencies or call external
  scanners (Semgrep, gitleaks, slopcheck...). Development tools (`pytest`, `ruff`) are fine.
- **Never block the agent by accident.** Internal errors end with exit 0 and at most one short
  warning; a crash of zero-token-guard must never break the user's session.
- **Every new rule ships with tests**: at least one vulnerable example it must catch and one
  safe example it must not flag. False positives get the tool uninstalled.
  Then run `python scripts/generate_docs.py` to update `docs/rules.md` and
  `docs/detection.md`; a test fails while a page is out of date.
- **Closing a known gap**: when a change makes the tool find a case of
  [`tests/corpus/`](tests/corpus/) that was marked with `gap`, remove the mark. A test asks for
  it. Add the variants you thought of as new cases.
- **New rules on real code**: run `python scripts/measure_projects.py --show` before and after
  the change. It scans well-known projects, where nearly every report is a false positive. If
  the new reports are right, accept the numbers with `--update` and explain them in the pull
  request.
- **Never print full secrets** (mask them) and never send user code over the network.
- **Cross-platform.** Think about Windows paths (backslashes, spaces) and UTF-8.
- **Code, comments and documentation in English.** The one exception is `README.es.md`, the
  Spanish README: when you change `README.md`, change it too (or ask for help with the
  translation in the pull request). A test checks that both have the same sections, commands
  and benchmark numbers.

## Where a new rule goes

The rules are in `src/zero_token_guard/detectors/`, one folder for each language, and one file for
each family of weaknesses:

- `injection.py`: input that runs as code, as a query or as a command (`sql.py` in JavaScript).
- `html.py`: HTML written by a Python program (in JavaScript it is in `web.py`).
- `web.py`: what a web application shows, opens and fetches, and how it is configured.
- `redirects.py`: addresses that a JavaScript page sends the visitor to (in Python it is in
  `web.py`).
- `objects.py`: input that becomes a regular expression or a key of an object in JavaScript.
- `models.py`: AI models loaded by a Python program.
- `system.py`: temporary files, permissions of files, and Electron windows.
- `auth.py`: passwords, sessions and permissions.
- `crypto.py`: encryption and certificates.
- `leaks.py`: secrets and error details that end up in logs or answers.

A rule needs its registration (ID, CWE, fix hint) and its check, both in the file of its family.
`detector.py` calls every family, so it only changes when a new file is added. What the languages
share is in `common/`, and the checks of dependencies are in `packages/`. Add a folder for another
language together with its first rule.

## Never copy code or text without the right to use it

Ideas and approaches are free; copyrighted code and text are not.

- Write rules from public standards: OWASP Top 10, OWASP Cheat Sheets, CWE, OpenSSF guides.
- Do not copy text from books, courses, blog posts or proprietary rule sets.
- **Never copy Semgrep registry rules**: their license forbids redistribution.
- If you adapt anything from an MIT-licensed project (for example a gitleaks pattern), say so in
  the pull request and add its license notice to [NOTICE](NOTICE).

## Reporting problems

Use the issue templates: **bug report**, **false positive** (code that was flagged but is safe)
or **new rule request**.
