# zero-token-guard — Issue backlog

Unassigned task list. Each numbered item becomes one GitHub issue, created in this order, so
the backlog number is the GitHub issue number (`#N` references below rely on that).
Each `## Milestone` heading becomes a real GitHub milestone.
Labels in brackets. `good first issue` = small and self-contained.

Principle: the core is 100% built by the project team. No external scanners are required or
executed by the core. Other tools are only used as inspiration (with credit in `NOTICE`).

## Milestone 0 — Project setup

1. **Add project structure, NOTICE and pyproject.toml** [setup]
   Give the repository its base layout so every other task has a place to live.

   **What to do**
   - Create `src/zero_token_guard/` (with `__init__.py`), `src/zero_token_guard/detectors/`, `tests/`, `docs/` and `examples/`.
   - Add `pyproject.toml`: package name `zero-token-guard`, `requires-python = ">=3.11"` (needed for the standard `tomllib` module), console command `zero-token-guard`, no runtime dependencies, `pytest` and `ruff` as optional `dev` dependencies.
   - Add a minimal CLI stub that only supports `--version`.
   - Add `NOTICE` crediting the projects that inspired the design (gitleaks, slopcheck, OpenSSF guide).
   - Add `.gitattributes` so text files use LF line endings on every operating system.

   **Done when**
   - [ ] `pip install -e ".[dev]"` works in a clean virtual environment
   - [ ] `zero-token-guard --version` prints the version
   - [ ] The package declares no runtime dependencies

2. **Write initial README** [docs] [good first issue]
   A visitor should understand in 30 seconds what the project is and that it is still a work in progress.

   **What to do**
   - One-line pitch: "Security for AI coding agents that costs zero tokens when your code is clean".
   - Short "How it works" diagram (based on section 3 of `PROJECT_BRIEF.md`).
   - Planned features: the three built-in detectors, the installer, the pre-commit check, zero tokens when clean.
   - A clear "Status: work in progress, not ready for use" line.
   - Links to `PROJECT_BRIEF.md` and `CONTRIBUTING.md`.

   **Done when**
   - [ ] The README renders correctly on GitHub
   - [ ] It does not present planned features as if they were already available

3. **Add CONTRIBUTING.md, issue templates and PR template** [setup] [docs] [good first issue]
   Make it easy for a new contributor to start and for maintainers to receive useful reports.

   **What to do**
   - `CONTRIBUTING.md`: create a virtual environment (Windows and macOS/Linux commands), `pip install -e ".[dev]"`, run `ruff check` and `pytest`, comment on an issue before starting it, one issue per pull request, every new rule ships with tests, and the rule "never copy code or text without the right to use it".
   - `.github/ISSUE_TEMPLATE/`: bug report, false positive report (code sample + rule ID) and new rule request.
   - `.github/pull_request_template.md`: linked issue (`Closes #N`), tests added, checklist.

   **Done when**
   - [ ] The "New issue" page on GitHub offers the three templates
   - [ ] Someone new can run the tests by following `CONTRIBUTING.md` only

4. **Set up GitHub Actions CI** [setup]
   Every change is checked automatically on the three operating systems the tool supports.

   **What to do**
   - `.github/workflows/ci.yml`, triggered on every push and pull request.
   - Matrix: Ubuntu, Windows and macOS, with Python 3.11 (oldest supported) and the latest stable Python.
   - Steps: install with `dev` extras, `ruff check`, `pytest`.

   **Done when**
   - [ ] CI runs green on a pull request on the three systems
   - [ ] A failing test or a lint error makes the check fail

## Milestone 1 — Core hook

5. **Research Claude Code hooks and document findings** [research]
   Confirm how Claude Code really talks to hooks before writing the core logic. Every other task in this milestone depends on this one.

   **What to do**
   Read the official Claude Code hooks documentation and answer, with links:
   - The exact JSON that `PostToolUse` sends on stdin, and where the file path is for Write, Edit, MultiEdit and NotebookEdit.
   - How the `matcher` in `settings.json` selects which tools trigger the hook.
   - What exit 0, exit 2 and other exit codes do, and whether stderr/stdout reach Claude, the user, or both.
   - The default hook timeout and how to change it.
   - The working directory, useful environment variables (e.g. the project directory) and whether a session ID is available.
   - Whether structured JSON output on stdout is a better way than exit 2 to send feedback to Claude.

   Write the answers in `docs/hooks-notes.md`.

   **Done when**
   - [ ] Every question above is answered with a link to the source
   - [ ] The notes include at least one real stdin payload, captured with a tiny logging hook
   - [ ] Any difference from the flow in section 3 of `PROJECT_BRIEF.md` is written down

6. **Hook entry point: read edited file paths from stdin** [core]
   `zero-token-guard hook` reads what Claude Code sends and knows which files were edited.

   **What to do**
   - Read stdin as UTF-8 JSON using the format documented in #5.
   - Extract the edited file path(s) and resolve relative paths against the project directory.
   - Empty or malformed input, or a tool that does not edit files: exit 0 silently.

   **Done when**
   - [ ] Unit tests with sample payloads for each file-editing tool
   - [ ] Malformed input ends with exit 0 and no output
   - [ ] Windows paths with backslashes and spaces are handled

7. **Skip files that should not be scanned** [core] [good first issue]
   Do not waste time (or produce noise) on files that are not source code written by the user.

   **What to do**
   - Skip folders: `node_modules/`, `.git/`, `dist/`, `build/`, `venv/`, `.venv/`, `__pycache__/` and similar.
   - Skip binary files (NUL byte in the first KB) and images or archives by extension.
   - Skip files larger than a size limit (e.g. 1 MB).
   - Accept extra ignore patterns and the size limit from the config file (#22).

   **Done when**
   - [ ] Each skip rule has a test, including Windows-style paths
   - [ ] The decision is made before reading the whole file

8. **Detector interface and single-pass runner** [core]
   One common shape for findings and detectors, so every detector plugs in the same way and each file is read only once.

   **What to do**
   - `Finding` model: file, line, rule ID, title, CWE, severity, message, fix hint.
   - Detector interface: receives the path and the file text (plus the Python AST, parsed once, for `.py` files) and returns a list of findings; each detector declares which file types it handles.
   - `runner.py`: reads the file once (UTF-8, invalid bytes replaced), runs every applicable detector on it and collects the findings.

   **Done when**
   - [ ] A dummy detector in the tests proves the interface works
   - [ ] A test confirms each file is read only once per run
   - [ ] A detector that raises an error does not stop the others (see #11)

9. **Compact message formatter** [core]
   The message Claude receives must be as short as possible but enough to fix the problem.

   **What to do**
   - One line per finding: `file:line  RULE-ID (CWE-XX)  short fix hint`.
   - Paths relative to the project root.
   - Sort by severity, then by line.
   - Show at most 5 findings (configurable in #22), then `+N more`.

   **Done when**
   - [ ] Tests for the format, the limit and `+N more`
   - [ ] The output never contains a full secret (uses the masking from #14)

10. **Exit code behavior** [core]
    Claude must hear nothing when the code is clean and get the message when it is not.

    **What to do**
    - No findings: exit 0 and print nothing.
    - Findings: exit 2 and write the formatted message to stderr, or the mechanism that #5 shows is best.

    **Done when**
    - [ ] The behavior matches `docs/hooks-notes.md`
    - [ ] Checked in a real Claude Code session that Claude receives the message and the user's workflow is not interrupted

11. **Timeouts and safe failure** [core]
    An internal problem of the tool must never block or break the user's session.

    **What to do**
    - A total time budget per run (a few seconds, configurable in #22), always below Claude Code's own hook timeout.
    - Catch every error from detectors; one failing detector does not cancel the others.
    - Network checks (#17) get their own short timeout.
    - On any internal error: exit 0 with at most one short warning line.

    **Done when**
    - [ ] Tests: a detector that raises and a detector that hangs both end with exit 0
    - [ ] No Python traceback ever reaches Claude

12. **Avoid repeated findings and support inline ignores** [core]
    Do not spend tokens repeating the same finding on every edit, without ever letting a problem disappear for good.

    **What to do**
    - Fingerprint each finding with rule ID + file + normalized text of the flagged line (not the line number, so it survives lines moving).
    - In the hook, report the same fingerprint at most twice per session (configurable in #22); after that, stay silent about it during that session.
    - `scan` (#27) and the pre-commit check (#28) never deduplicate, so a silenced finding is still caught before it is committed.
    - Store fingerprints in a small cache outside the repository, never the secret values themselves.
    - Inline ignores for accepted risks: `# ztg-ignore: CWE-89` (Python) or `// ztg-ignore: CWE-89` (JS/TS) on the same line or the line above. The rule or CWE must be named; there is no blanket ignore.

    **Done when**
    - [ ] Test: a finding is reported, then silenced after the limit
    - [ ] Test: the same finding is still reported by `scan`
    - [ ] Test: an ignore comment silences only the rule it names

13. **Severity threshold** [core]
    Only bother Claude with findings that matter.

    **What to do**
    - Severity levels: low, medium, high, critical.
    - Default: report only high and critical.
    - Configurable in the config file (#22) and with `--min-severity` in `scan` (#27).

    **Done when**
    - [ ] Tests for the default and for a custom threshold

14. **Privacy and safe output** [core] [security]
    The tool protects secrets and personal data; it must never leak them itself.

    **What to do**
    - A masking helper: keep the first 4 and last 3 characters and hide the rest (`AKIA****XYZ`); short values are fully hidden.
    - Every detector that reports a secret or personal data uses it (#15, #16).
    - Network: only package names (and versions, for #48) are sent to public registries; no telemetry, never user code.
    - Cache files never store secret values, only fingerprints.

    **Done when**
    - [ ] Tests prove no output path prints an unmasked secret
    - [ ] A "Privacy" section in the README explains exactly what goes over the network

## Milestone 2 — Built-in detectors

15. **Secrets detector** [detector] [security]
    Catch API keys, tokens and passwords written directly in the code.

    **What to do**
    - About 20 own regex rules: AWS keys, GitHub tokens, Stripe, Google API keys, Slack tokens and webhooks, private key blocks (`-----BEGIN ... PRIVATE KEY-----`), connection strings with passwords, and generic assignments like `password = "..."` or `api_key = "..."`.
    - Entropy check for the generic rules and an allowlist of placeholders (`your-api-key`, `changeme`, `xxx`, `<...>`, `${VAR}`) to avoid false positives.
    - Mask every value in the output (#14).
    - Inspired by gitleaks: credit it in `NOTICE`, and include its MIT notice if any pattern is adapted.

    **Done when**
    - [ ] Every rule has a vulnerable and a safe example (#21)
    - [ ] Reading a value from the environment (`os.environ["API_KEY"]`, `process.env.API_KEY`) is not flagged
    - [ ] No full secret appears in any output

16. **Personal data detector** [detector] [security]
    Catch personal information written into code, config or docs before it gets published, e.g. a personal email in a config file or a real phone number in test data.

    **What to do**
    - Rules for personal email addresses, phone numbers, national ID numbers (only formats with a checksum or a very specific shape) and credit card numbers (validated with the Luhn check).
    - Allowlist: `noreply` addresses (e.g. `@users.noreply.github.com`), `example.com/.org/.net`, obvious test values, and a user-defined list in the config file (#22) for addresses meant to be public.
    - Choose default severities so the dangerous cases are reported by default (proposal: card and ID numbers = high, personal emails in code or config = high, phone numbers = medium).
    - Mask every value in the output (#14).

    **Done when**
    - [ ] Every rule has a vulnerable and a safe example (#21)
    - [ ] `user@example.com` and `123+name@users.noreply.github.com` are not flagged
    - [ ] False positives checked on a few real open-source repositories

17. **Hallucinated package detector** [detector] [security]
    Catch packages that AI agents invent (they may not exist, or an attacker may have registered the name with malware).

    **What to do**
    - Run only when `requirements*.txt`, `pyproject.toml` (read with `tomllib`) or `package.json` changes.
    - Ask PyPI and npm (standard `urllib`) about each package. Flag: does not exist, very new with few releases or downloads, name very similar to a popular package (typosquatting).
    - Cache answers locally with an expiry date; when offline, skip silently.
    - Send only package names (#14).
    - Inspired by slopcheck: credit it in `NOTICE`.

    **Done when**
    - [ ] Tests use mocked registry answers (no real network in CI)
    - [ ] A made-up package in `requirements.txt` is reported
    - [ ] An offline run finishes silently within the time budget (#11)

18. **Python vulnerability rules (using `ast`)** [detector] [security]
    Catch the most common insecure Python patterns written by AI agents.

    **What to do**
    Rules built with the standard `ast` module:
    - SQL built with formatting, concatenation or f-strings and passed to `execute` (CWE-89).
    - `eval` / `exec` with non-constant input (CWE-95).
    - `subprocess` / `os.system` with `shell=True` and variable input (CWE-78).
    - `requests` calls with `verify=False` (CWE-295).
    - `pickle.loads`, and `yaml.load` without `SafeLoader` (CWE-502).
    - Hardcoded `DEBUG = True` in settings files (CWE-489).

    Files with syntax errors are skipped silently.

    **Done when**
    - [ ] Every rule has a vulnerable and a safe example (#21), e.g. a parameterized query is not flagged
    - [ ] Every rule has full metadata (#20)

19. **JavaScript/TypeScript vulnerability rules** [detector] [security]
    Catch the most common insecure JS/TS patterns written by AI agents.

    **What to do**
    Careful regex or simple parsing (no external parser yet) for `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs` and `.cjs`:
    - `eval` / `new Function` (CWE-95).
    - `innerHTML` assigned with variables (CWE-79).
    - `child_process.exec` with template strings (CWE-78).
    - SQL built with template strings (CWE-89).
    - `rejectUnauthorized: false` (CWE-295).

    Ignore matches inside comments where possible, and document the known limits of the regex approach.

    **Done when**
    - [ ] Every rule has a vulnerable and a safe example (#21)
    - [ ] Every rule has full metadata (#20)

20. **Rule metadata: CWE, OWASP Top 10, severity, fix hint** [detector] [docs]
    Every rule explains itself the same way, so messages, docs and the coverage table come from one source.

    **What to do**
    - A central rule registry. Each rule has: ID (e.g. `ZTG-PY-001`), title, CWE, OWASP Top 10 category, severity, one-line fix hint and a link to the matching OWASP Cheat Sheet.
    - Write everything from public standards (OWASP, CWE); never copy from copyrighted books or proprietary rule sets.

    **Done when**
    - [ ] A test fails if any rule is missing a field
    - [ ] The registry can be used to generate the rules page (#38) and the coverage table (#39)

21. **Rule test suite (vulnerable + safe examples per rule)** [testing] [good first issue]
    Keep false positives low: a security tool that complains about safe code gets uninstalled.

    **What to do**
    - A simple layout such as `tests/rules/<RULE-ID>/vulnerable.*` and `safe.*`.
    - A test that runs every rule on its examples: vulnerable must be caught, safe must not.
    - A test that fails if a rule has no examples.

    **Done when**
    - [ ] Every existing rule has at least one vulnerable and one safe example
    - [ ] Adding a rule without examples makes the suite fail

## Milestone 3 — Configuration, installer and pre-commit

22. **Config file `.zero-token-guard.toml`** [config]
    Let users adapt the tool without touching code.

    **What to do**
    - Settings: enable/disable each detector, severity threshold, ignored paths, file size limit, max findings, timeout, repeat limit (#12), personal data allowlist (#16), commit email check mode (#29).
    - Read it with the standard `tomllib`. Look for it in the project root, then in the user's home folder.
    - An invalid config file: one short warning and default values, never a crash.

    **Done when**
    - [ ] Tests for defaults, a valid file and an invalid file
    - [ ] Every setting is documented in the README

23. **`install` command** [installer]
    One command activates the hook, without breaking the user's existing Claude Code settings.

    **What to do**
    - Add the `PostToolUse` hook (with the matcher found in #5) to `.claude/settings.json`.
    - Merge with existing content: keep other hooks and settings, never duplicate our entry.
    - Make a backup of the file before writing, and print what changed.

    **Done when**
    - [ ] Tests with no settings file, a file with other hooks, and a file where the hook is already installed
    - [ ] Running `install` twice changes nothing the second time

24. **Project install vs global install** [installer]
    Users choose whether the guard protects one project or all of them.

    **What to do**
    - `install --project` (default): `.claude/settings.json` in the current project.
    - `install --global`: the user-level Claude Code settings file.
    - `doctor` (#25) shows which one is active.

    **Done when**
    - [ ] Tests for both locations, on Windows paths too

25. **`doctor` command** [installer] [good first issue]
    One command tells the user whether everything is working and how to fix what is not.

    **What to do**
    Show, each item as OK or warning with a one-line fix:
    - Version and Python version.
    - Whether the Claude Code hook is installed (project and/or global).
    - Whether the pre-commit check is installed (#28).
    - Active detectors and the config file found.
    - Network access for package checks.
    - The commit email check (#29).

    **Done when**
    - [ ] Output fits on one screen
    - [ ] Tests for the main OK/warning cases

26. **`uninstall` command** [installer]
    Remove the hook cleanly, as if it had never been installed.

    **What to do**
    - Remove only our hook entry from `.claude/settings.json` (project or `--global`), keeping every other setting.
    - Removing the CLAUDE.md snippet is added later in #32.

    **Done when**
    - [ ] Test: install then uninstall leaves the settings file as it was
    - [ ] Uninstalling when nothing is installed is a no-op with a short message

27. **`scan` command for manual scans** [core]
    Run the detectors outside Claude Code: on demand, in CI and from the pre-commit check.

    **What to do**
    - `zero-token-guard scan <path>` for a file or a whole folder (respecting #7).
    - `--staged` to scan the content staged in git (used by #28).
    - `--min-severity` (#13); no deduplication (#12); full list of findings, not limited to 5.
    - Exit 0 when clean and 1 when there are findings, so CI can fail on them.

    **Done when**
    - [ ] Tests for a file, a folder and `--staged`
    - [ ] Exit codes documented in the README

28. **pre-commit check** [installer] [security]
    Catch what the Claude Code hook cannot see: code and text you write or paste yourself. Runs on every `git commit`.

    **What to do**
    - `zero-token-guard install --git-hook` writes `.git/hooks/pre-commit`, which runs `zero-token-guard scan --staged`. If a pre-commit hook already exists, chain ours instead of overwriting it.
    - Add `.pre-commit-hooks.yaml` so users of the pre-commit framework can enable it too.
    - Scan the staged content (what will actually be committed), not the working files.
    - Block the commit when there are findings; document `git commit --no-verify` as the explicit way to skip it.
    - Include the commit email check (#29).
    - `uninstall --git-hook` removes it.

    **Done when**
    - [ ] Test in a temporary repository: committing a file with a fake key is blocked and a clean commit passes
    - [ ] Works on Windows (Git for Windows), macOS and Linux

29. **Commit email check** [installer] [security]
    Warn before a personal email address is published in commit metadata. This happens silently when `git config user.email` is a personal address, and it cannot be undone once pushed.

    **What to do**
    - Read the effective `git config user.email` for the repository.
    - If the remote is on GitHub and the address is not a `@users.noreply.github.com` address, warn and explain the fix in 3 lines or less: where to find the noreply address, the `git config user.email` command, and the GitHub settings "Keep my email addresses private" and "Block command line pushes that expose my email".
    - Run it in the pre-commit check (#28) and in `doctor` (#25).
    - Default: warning only; the config file (#22) can turn it into a block or allow specific addresses meant to be public.

    **Done when**
    - [ ] Tests for a personal address, a noreply address and an allowed address
    - [ ] The warning never blocks a commit unless the user configured it to

30. **Windows support** [installer] [core]
    The main developer uses Windows; everything must work there as well as on macOS and Linux.

    **What to do**
    - Test backslash paths, spaces in folder names, non-ASCII folder names and UTF-8 file contents.
    - Test the hook from Claude Code running in PowerShell and in Git Bash.
    - Test `install`, `uninstall` and the pre-commit check on Windows.

    **Done when**
    - [ ] A Windows checklist in `docs/` is completed and all problems found are fixed
    - [ ] CI (#4) covers the Windows cases that can be automated

## Milestone 4 — Minimal instructions for Claude

31. **Write the minimal security CLAUDE.md snippet (~20 lines)** [docs] [security]
    Prevent common mistakes before they happen, with very few tokens.

    **What to do**
    - About 20 lines of concrete rules (e.g. "use parameterized queries", "read secrets from environment variables", "never disable TLS verification").
    - Own wording based on the ideas of the OpenSSF "Security-Focused Guide for AI Code Assistant Instructions". Check its license and credit it in `NOTICE`.
    - Concrete rules only; the guide notes that "act as a security expert" does not help.

    **Done when**
    - [ ] The snippet is in the repository with its attribution
    - [ ] It stays at about 20 lines

32. **Installer adds the snippet to CLAUDE.md** [installer]
    `install` also adds the snippet, and `uninstall` removes it, without touching the rest of the file.

    **What to do**
    - Insert the snippet between start/end markers (e.g. `<!-- zero-token-guard:start -->` and `<!-- zero-token-guard:end -->`).
    - If the markers already exist, update the content between them instead of adding it again.
    - Extend `uninstall` (#26) so it removes the block and leaves the rest of CLAUDE.md untouched.

    **Done when**
    - [ ] Tests: no CLAUDE.md, an existing CLAUDE.md, the snippet already present, and uninstall

## Milestone 5 — Testing and measurement

33. **Vulnerable example files** [testing] [good first issue]
    Small files that show what the guard catches, used in demos and manual tests.

    **What to do**
    - `examples/` with an SQL injection, a hardcoded API key, a file with fake personal data and a `requirements.txt` with a made-up package.
    - Each file has a comment with the expected finding.
    - Use obviously fake, documented values (e.g. AWS's `AKIAIOSFODNN7EXAMPLE`) so GitHub's secret protection does not block the push.

    **Done when**
    - [ ] `zero-token-guard scan examples/` reports every expected finding

34. **Unit tests for the core** [testing]
    Protect the core from regressions.

    **What to do**
    - Tests for the stdin parser, file filter, runner, formatter, masking, config, deduplication and exit codes.
    - Measure coverage (e.g. with `pytest --cov`, as a dev-only tool) and keep it high for the core.

    **Done when**
    - [ ] Core coverage of at least 80%
    - [ ] Tests run in CI on the three systems (#4)

35. **End-to-end manual test with Claude Code** [testing]
    Confirm the whole flow works in a real session, not only in unit tests.

    **What to do**
    - Write `docs/e2e-checklist.md`: install, ask Claude to write vulnerable code, check the hook reports it, check Claude fixes it, check a clean edit produces no message, uninstall.
    - Run it on Windows and on at least one other system.

    **Done when**
    - [ ] The checklist is passed on two operating systems and the results are recorded

36. **Token benchmark** [testing] [docs]
    Prove the main claim of the project with numbers.

    **What to do**
    - Pick 5 to 10 realistic coding tasks.
    - Run each one in three setups: without any guard, with zero-token-guard, and with an AI-based security review (skill or prompt). Repeat each run 3 times.
    - Record tokens used and vulnerabilities left in the final code.
    - Publish the method and results in `docs/benchmark.md` and a summary table in the README.

    **Done when**
    - [ ] Anyone can repeat the benchmark by following `docs/benchmark.md`

37. **Performance check** [testing]
    The hook runs after every edit, so it must be fast.

    **What to do**
    - Measure hook time on small, medium and large files, with and without the package check (cached and not cached).
    - Target: well under a few seconds per edit on a normal laptop.
    - Add a simple timing test to catch big slowdowns.

    **Done when**
    - [ ] Results are published in the docs
    - [ ] Any part that misses the target has its own issue

## Milestone 6 — Documentation and launch

38. **Rules documentation page** [docs]
    One page that explains every rule.

    **What to do**
    - `docs/rules.md` with a table: ID, what it detects, CWE, OWASP category, severity, vulnerable example, how to fix.
    - Ideally generated from the rule registry (#20) so it never gets out of date.

    **Done when**
    - [ ] Every rule in the registry appears on the page

39. **Coverage table in the README** [docs]
    Show users what is covered and show contributors what is missing.

    **What to do**
    - Table of the OWASP Top 10 categories and the CWE Top 25 entries, marking which ones built-in rules cover.
    - Generated from the rule registry (#20) if possible.

    **Done when**
    - [ ] The table matches the current rules

40. **Demo GIF for the README** [docs]
    Show the value in a few seconds.

    **What to do**
    - Short recording: Claude writes vulnerable code, the guard catches it, Claude fixes it, the next edit is silent.
    - Keep it small (under ~5 MB) and readable.

    **Done when**
    - [ ] The GIF is at the top of the README

41. **Troubleshooting and FAQ** [docs]
    Answer the questions people will ask before installing.

    **What to do**
    - Include: "Why not just ask the AI to write secure code?", "Does it send my code anywhere?", "What if it reports a false positive?", "How do I skip a finding?", "Does it work on Windows?".
    - Troubleshooting: the hook does not run, the package check is slow, how to read `doctor` output.

    **Done when**
    - [ ] The FAQ is linked from the README

42. **Spanish README (`README.es.md`)** [docs] [good first issue]
    Make the project accessible to Spanish-speaking developers.

    **What to do**
    - Translate the README and link both versions to each other at the top.

    **Done when**
    - [ ] `README.es.md` matches the current English README

43. **First release v0.1.0** [release]
    The first version people can install and use.

    **What to do**
    - Requirements: Milestones 1 to 3 done.
    - `CHANGELOG.md`, version number in the package, git tag `v0.1.0` and GitHub release notes.

    **Done when**
    - [ ] The release is published on GitHub with notes

44. **Publish to PyPI** [release]
    So users can run `pip install zero-token-guard`.

    **What to do**
    - Publish from GitHub Actions using PyPI trusted publishing (no API token stored in the repository).
    - Test on TestPyPI first.

    **Done when**
    - [ ] `pip install zero-token-guard` works on Windows, macOS and Linux

45. **Launch posts** [community]
    Let developers know the tool exists.

    **What to do**
    - Posts for Reddit, Discord communities, a dev.to article and LinkedIn, including the benchmark numbers (#36) and the demo GIF (#40).

    **Done when**
    - [ ] Posts published and linked in a Discussions announcement

## Milestone 7 — Future

46. **Full OWASP Top 10 coverage** [detector] [enhancement]
    Cover every OWASP Top 10 category that can be detected by reading code.

    **What to do**
    - Use the coverage table (#39) to find the missing categories and open one issue per new rule.
    - Write down which categories cannot be detected by reading code (e.g. business logic) and why.

    **Done when**
    - [ ] Every detectable category has at least one rule with tests

47. **Full CWE Top 25 coverage** [detector] [enhancement]
    Cover every CWE Top 25 entry that can be detected by reading code.

    **What to do**
    - Same approach as #46, using the CWE Top 25 list.

    **Done when**
    - [ ] Every detectable entry has at least one rule with tests

48. **Own vulnerable-dependency checker** [detector] [enhancement]
    Warn when a dependency version has known vulnerabilities.

    **What to do**
    - Check dependency names and versions against the public OSV database (own implementation with `urllib`, no external tool).
    - Only names and versions are sent (#14); cache answers; skip silently when offline.

    **Done when**
    - [ ] A dependency with a known vulnerability is reported, with tests using mocked answers

49. **Support other agents (Codex, Cursor, Gemini CLI)** [enhancement]
    Bring the same protection to other AI coding agents.

    **What to do**
    - Research each agent's hook or extension mechanism and document it, as #5 did for Claude Code.
    - Add a small adapter per agent that turns its input into the same internal format.

    **Done when**
    - [ ] At least one other agent is supported, with install instructions
