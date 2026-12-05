# zero-token-guard — Issue backlog

Unassigned task list. Each numbered item becomes one GitHub issue, created in this order.
Each `## Milestone` heading becomes a real GitHub milestone.
Labels in brackets. `good first issue` = small and self-contained.

Principle: the core is 100% built by the project team. No external scanners are required or
executed by the core. Other tools are only used as inspiration (with credit in `NOTICE`).

## Milestone 0 — Project setup

1. **Add project structure, NOTICE and pyproject.toml** [setup]
   Folders: `src/zero_token_guard/`, `src/zero_token_guard/detectors/`, `tests/`, `docs/`, `examples/`. Add `NOTICE` with credits. `pyproject.toml` with package name `zero-token-guard`, Python 3.11+ (needed for the standard `tomllib` module), CLI entry point, no runtime dependencies.

2. **Write initial README** [docs] [good first issue]
   One-line pitch ("Security for AI coding agents that costs zero tokens when your code is clean"), how it works diagram, planned features, status: work in progress.

3. **Add CONTRIBUTING.md, issue templates and PR template** [setup] [docs] [good first issue]
   Include: how to set up a virtual environment, run `ruff` and `pytest`, and the rule "never copy code or text without the right to use it".

4. **Set up GitHub Actions CI** [setup]
   Run `ruff check` and `pytest` on Windows, macOS and Linux, with the oldest supported Python (3.11) and the latest one, for every push and pull request.

## Milestone 1 — Core hook

5. **Research Claude Code hooks and document findings** [research]
   Confirm in the official docs: PostToolUse input JSON, which tools edit files (Write, Edit, MultiEdit), exit code behavior, how stderr is shown to Claude, timeouts. Write results in `docs/hooks-notes.md`. Everything in the core hook depends on this.

6. **Hook entry point: read edited file paths from stdin** [core]
   Parse the JSON Claude Code sends and extract the edited file path(s).

7. **Skip files that should not be scanned** [core] [good first issue]
   Ignore binaries, images, `node_modules/`, `.git/`, `dist/`, `build/`, virtual environments and paths from config.

8. **Detector interface and single-pass runner** [core]
   Define a common `Finding` model (file, line, rule id, CWE, severity, message, fix hint) and a detector interface. Read each file once and run all detectors on it in the same Python process.

9. **Compact message formatter** [core]
   Output format: `file:line  RULE (CWE-XX)  short fix hint`. Max 5 findings, then "+N more".

10. **Exit code behavior** [core]
    Clean: exit 0 with no output. Findings: exit 2 and write the compact message to stderr (confirm against the research in issue "Research Claude Code hooks").

11. **Timeouts and safe failure** [core]
    If a detector crashes or takes too long, never block Claude: exit 0 with at most one short warning.

12. **Avoid repeated findings and support inline ignores** [core]
    Fingerprint findings already reported in the session. Stay silent about a finding only while the file has not changed since it was reported; if the file is edited again and the problem is still there, report it again, so a vulnerability is never hidden just because it was seen once. Support comments like `# ztg-ignore: CWE-89` for accepted risks.

13. **Severity threshold** [core]
    By default report only high/critical findings. Configurable.

14. **Privacy and safe output** [core] [security]
    Never print full secrets (mask like `AKIA****XYZ`). Never send user code anywhere; only package names go to PyPI/npm.

## Milestone 2 — Built-in detectors

15. **Secrets detector** [detector] [security]
    Own regex rules for high-value secrets: AWS, GitHub, Stripe, Google, Slack, private keys, connection strings, generic `password = "..."`. Use entropy checks and placeholder allowlists to reduce false positives. Inspired by gitleaks (credit in `NOTICE`; add its MIT notice if any pattern is adapted).

16. **Hallucinated package detector** [detector] [security]
    Runs only when `requirements.txt`, `pyproject.toml` or `package.json` changes (read `pyproject.toml` with the standard `tomllib`). Ask PyPI/npm if each package exists; flag missing packages, very new packages with few downloads, and names very similar to popular packages. Cache results locally; skip silently when offline. Inspired by slopcheck (credit in `NOTICE`).

17. **Python vulnerability rules (using `ast`)** [detector] [security]
    First rules: SQL built with formatting/concatenation/f-strings passed to `execute` (CWE-89), `eval`/`exec` on non-constant input (CWE-95), `subprocess`/`os.system` with `shell=True` and variables (CWE-78), `verify=False` (CWE-295), `pickle.loads` / `yaml.load` without SafeLoader (CWE-502), hardcoded `DEBUG = True` (CWE-489).

18. **JavaScript/TypeScript vulnerability rules** [detector] [security]
    First rules: `eval` / `new Function` (CWE-95), `innerHTML` with variables (CWE-79), `child_process.exec` with template strings (CWE-78), SQL built with template strings (CWE-89), `rejectUnauthorized: false` (CWE-295).

19. **Rule metadata: CWE, OWASP Top 10, severity, fix hint** [detector] [docs]
    Every rule has an ID, CWE, OWASP category, severity, one-line fix hint and a link to the matching OWASP Cheat Sheet. Rules are written from public standards (OWASP, CWE), never copied from copyrighted books or proprietary rule sets.

20. **Rule test suite (vulnerable + safe examples per rule)** [testing] [good first issue]
    Every rule needs at least one example it must catch and one safe example it must NOT flag.

## Milestone 3 — Configuration and installer

21. **Config file `.zero-token-guard.toml`** [config]
    Enable/disable detectors, severity threshold, ignored paths, max findings, timeout. Read it with the standard `tomllib` module (no extra dependency).

22. **`install` command** [installer]
    Add the hook to `.claude/settings.json` without breaking or duplicating existing settings.

23. **Project install vs global install** [installer]
    Install for one project or for all projects (user-level settings).

24. **`doctor` command** [installer] [good first issue]
    Show: version, Python version, whether the hook is installed, active detectors, config file found, network access for package checks.

25. **`uninstall` command** [installer]
    Remove the hook from `.claude/settings.json` cleanly, keeping every other setting. (Removing the CLAUDE.md snippet is part of issue "Installer adds the snippet to CLAUDE.md", which comes later.)

26. **`scan` command for manual scans** [core]
    `zero-token-guard scan <path>` runs the detectors outside the hook, useful for testing and CI.

27. **Windows support** [installer] [core]
    Test backslash paths, spaces in folder names, UTF-8 encoding and PowerShell.

## Milestone 4 — Minimal instructions for Claude

28. **Write the minimal security CLAUDE.md snippet (~20 lines)** [docs] [security]
    Own wording based on the ideas of the OpenSSF "Security-Focused Guide for AI Code Assistant Instructions" (check its license and credit it). Concrete rules, not "act as a security expert".

29. **Installer adds the snippet to CLAUDE.md** [installer]
    Use start/end markers so it can be updated or removed and is never added twice. Extend `uninstall` so it also removes the snippet, leaving the rest of CLAUDE.md untouched.

## Milestone 5 — Testing and measurement

30. **Vulnerable example files** [testing] [good first issue]
    `examples/` with an SQL injection, a hardcoded API key and a `requirements.txt` with a made-up package.

31. **Unit tests for the core** [testing]
    Stdin parser, file filter, runner, formatter, masking, config.

32. **End-to-end manual test with Claude Code** [testing]
    Checklist: install, ask Claude to write vulnerable code, confirm the hook reports it and Claude fixes it.

33. **Token benchmark** [testing] [docs]
    Same tasks without the guard, with zero-token-guard, and with an AI-based security review. Publish the numbers in the README.

34. **Performance check** [testing]
    Measure hook time per edit. Target: a few seconds max on a normal laptop.

## Milestone 6 — Documentation and launch

35. **Rules documentation page** [docs]
    Table of all rules: ID, what it detects, CWE, severity, example, how to fix.

36. **Coverage table in the README** [docs]
    Which OWASP Top 10 categories and CWE Top 25 entries are covered.

37. **Demo GIF for the README** [docs]
    Claude writes vulnerable code, the guard catches it, Claude fixes it.

38. **Troubleshooting and FAQ** [docs]
    Include "Why not just ask the AI to write secure code?" and "Does it send my code anywhere?".

39. **Spanish README (`README.es.md`)** [docs] [good first issue]

40. **First release v0.1.0** [release]
    Tag, changelog, GitHub release notes.

41. **Publish to PyPI** [release]
    `pip install zero-token-guard`.

42. **Launch posts** [community]
    Reddit, Discord communities, dev.to article, LinkedIn.

## Milestone 7 — Future

43. **Full OWASP Top 10 coverage** [detector] [enhancement]

44. **Full CWE Top 25 coverage** [detector] [enhancement]

45. **Own vulnerable-dependency checker** [detector] [enhancement]
    Check dependency versions against the public OSV vulnerability database (own implementation).

46. **Support other agents (Codex, Cursor, Gemini CLI)** [enhancement]

47. **pre-commit integration as a second safety net** [enhancement]
