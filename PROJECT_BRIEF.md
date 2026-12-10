# zero-token-guard — Project Brief

> This document explains the full idea, design and plan of the project.
> It is written so an AI coding assistant (e.g. Claude Code in VS Code) or a new
> contributor can understand the project and start working on it.

---

## 1. One-line pitch

**A local security layer for AI coding agents that costs zero tokens when your code is clean.**

## 2. The problem

- AI coding agents (Claude Code, Codex, Cursor...) write code fast but often introduce vulnerabilities:
  SQL injection, hardcoded API keys, unsafe `eval`, `shell=True`, disabled SSL verification, etc.
- They also **hallucinate packages** that do not exist. Attackers register those names with malware
  (*slopsquatting*).
- Existing solutions are either **paid services** or **ask the AI to review its own code**, which
  spends tokens on every check (money, or usage limits on cheaper plans).
- Developer surveys (Stack Overflow, Atlassian, Harness 2025–2026) show that reviewing and fixing
  AI-generated code is now one of the biggest pain points.

## 3. The solution

A tool that runs **locally as a Claude Code hook**. Every time the agent edits a file, it scans
**only that file** with deterministic detectors (no AI involved):

```
Claude edits a file
      |
      v
Claude Code runs the zero-token-guard hook automatically
      |   (receives JSON with the edited file path)
      v
Built-in detectors scan ONLY that file, locally
      |
      +-- clean    -> exit 0, no output -> Claude never notices -> 0 tokens
      |
      +-- problem  -> exit 2 + one short message on stderr, e.g.
                      app.py:42  SQL injection (CWE-89): use parameterized queries
                      -> Claude Code shows it to Claude -> Claude fixes it
                      -> Claude edits again -> hook runs again
```

Key idea: **the scanners do the heavy work for free; the AI only spends tokens when there is a
real problem, and only on a tiny message.**

It is NOT a server or a background program. Claude Code calls the script after each edit; it runs
for a few seconds and exits.

## 4. Core principles

1. **Zero tokens when clean.** Silent on success. Compact output on failure (file, line, rule, CWE,
   one-line fix hint). Max ~5 findings per message, then "+N more".
2. **100% our own engine, zero dependencies.** `pip install zero-token-guard` gives full
   protection. The core never requires or executes external scanners (Semgrep, gitleaks,
   slopcheck...). Those projects are only inspiration, credited in `NOTICE`.
3. **Standard library only.** The core uses only the Python standard library (`ast`, `re`,
   `json`, `urllib`, `tomllib`...), so installation is instant and works everywhere.
   Minimum Python is **3.11**, because `tomllib` (needed to read the config file and
   `pyproject.toml`) only exists in the standard library since 3.11.
4. **Never block the agent by accident.** If something crashes, times out or is missing, exit 0
   (at most one short warning). The tool must never break the user's workflow.
5. **Low false positives.** A security tool that complains about safe code gets uninstalled.
   Every rule needs tests with vulnerable AND safe examples.
6. **Private by design.** User code never leaves the machine. Only package names are sent to
   PyPI/npm to check if they exist. Secrets are always masked in output (`AKIA****XYZ`).
7. **Cross-platform.** Must work on Windows (main developer uses Windows), macOS and Linux.
   Written in Python. Handle backslash paths, spaces in paths and UTF-8.
8. **Efficient.** Read each file once, run all rules in a single pass, in the same Python process,
   scan only changed files, cache registry lookups.

## 5. Components

### 5.1 Hook entry point
- Reads the JSON that Claude Code sends on stdin after file-editing tools (Write, Edit, MultiEdit).
- Extracts edited file path(s).
- Skips binaries, images, `node_modules/`, `.git/`, `dist/`, `build/`, virtual environments and
  user-configured ignore paths.
- **First task: verify the exact hook contract in the official Claude Code hooks documentation**
  (PostToolUse input format, exit code behavior, how stderr is shown to Claude). Document findings
  in `docs/hooks-notes.md`. The flow above is the expected behavior and must be confirmed.

### 5.2 Built-in detector 1: Secrets and personal data
- Regex-based rules for high-value secrets: AWS keys, GitHub tokens, Stripe, Google, Slack,
  private keys (`-----BEGIN ... PRIVATE KEY-----`), generic `password = "..."`, connection strings.
- Inspired by **gitleaks** (MIT license). If any pattern is adapted from it, keep attribution in
  `NOTICE`.
- Use entropy checks / allowlists to reduce false positives (e.g. placeholders like `your-api-key`).
- Always mask the secret in output.
- Personal data rules: personal email addresses, phone numbers, national ID numbers (only formats
  with a checksum or a very specific shape) and credit card numbers (Luhn check). Allowlist for
  `noreply` addresses, `example.com` and user-configured public addresses. Values are masked too.

### 5.3 Built-in detector 2: Hallucinated packages
- Runs only when a dependency file changes: `requirements.txt`, `pyproject.toml`, `package.json`
  (later: `go.mod`, `Cargo.toml`).
- Asks PyPI/npm if each package exists. Flags: does not exist, created very recently, very few
  downloads, name very similar to a popular package (typosquatting).
- Inspired by **slopcheck** (MIT license). Credit it in `NOTICE`.
- Cache results locally to avoid repeated network calls. If offline, skip silently.

### 5.4 Built-in detector 3: Vulnerability rules
- **Python** using the standard `ast` module. First rules:
  - SQL built with string formatting / concatenation / f-strings passed to `execute` (CWE-89)
  - `eval` / `exec` with non-constant input (CWE-95)
  - `subprocess` / `os.system` with `shell=True` and variable input (CWE-78)
  - `requests` with `verify=False` (CWE-295)
  - `pickle.loads` / `yaml.load` without SafeLoader (CWE-502)
  - Hardcoded `DEBUG = True` in settings (CWE-489)
- **JavaScript/TypeScript** (start with careful regex/simple parsing, consider a parser later):
  - `eval`, `new Function` (CWE-95)
  - `innerHTML` assigned with variables (CWE-79)
  - `child_process.exec` with template strings (CWE-78)
  - SQL built with template strings (CWE-89)
  - `rejectUnauthorized: false` (CWE-295)
- Every rule has: ID, title, CWE, OWASP Top 10 category, severity, one-line fix hint, link to the
  relevant OWASP Cheat Sheet.
- Default: report only high/critical severity (configurable).

### 5.5 No external scanners
- The project builds its own detectors. It does not call Semgrep, gitleaks, slopcheck or any other
  scanner, and does not ship their rules.
- Note: Semgrep registry rules (Semgrep Rules License v1.0) forbid redistribution, so they must
  never be copied into this repo, even as a reference.

### 5.6 Minimal instructions for Claude
- A short CLAUDE.md snippet (~20 lines) with the most important secure-coding rules, based on the
  **OpenSSF Security-Focused Guide for AI Code Assistant Instructions** (check its license, credit it).
- Note from OpenSSF: telling the AI "you are a security expert" does not improve security; give
  concrete rules instead.
- The installer adds it between start/end markers so it can be updated or removed, never twice.

### 5.7 CLI
- `zero-token-guard install` — add the hook to `.claude/settings.json` (project or global) without
  breaking or duplicating existing settings; add the CLAUDE.md snippet.
- `zero-token-guard uninstall` — remove both cleanly.
- `zero-token-guard install --git-hook` / `uninstall --git-hook` — add or remove the pre-commit
  check (see 5.10).
- `zero-token-guard doctor` — show version, Python version, whether the Claude Code hook and the
  pre-commit check are installed, active detectors, config file, network access for package
  checks and the commit email check.
- `zero-token-guard hook` — the hook entry point (reads stdin).
- `zero-token-guard scan <path>` — manual scan (useful for testing and CI); `scan --staged` scans
  what is about to be committed.

### 5.8 Configuration
`.zero-token-guard.toml`: enable/disable detectors, severity threshold, ignore paths, max findings,
timeout, repeat limit, personal data allowlist, commit email check mode.

### 5.9 Avoid repeated noise
Remember reported findings (fingerprint: rule + file + normalized line text) during a session.
In the hook, the same finding is reported at most twice per session (configurable), then it stays
silent to save tokens. `scan` and the pre-commit check never deduplicate, so a silenced finding is
still caught before it is committed: nothing stays hidden for good.
Support inline ignore comments (e.g. `# ztg-ignore: CWE-89`) for accepted risks; the rule or CWE
must always be named.

### 5.10 Pre-commit check and commit email
- The Claude Code hook only sees files that Claude edits. Code or text the user writes or pastes
  is covered by a git pre-commit check that runs `scan --staged` and blocks the commit when there
  are findings (`git commit --no-verify` is the explicit way to skip it). Also offered through
  `.pre-commit-hooks.yaml` for users of the pre-commit framework.
- The same check (and `doctor`) warns when `git config user.email` is a personal address instead
  of a GitHub `noreply` address, because that address is published in every pushed commit and
  cannot be removed afterwards.

## 6. Legal and ethical rules for the project

- **Never copy code or text you do not have the right to use.** Ideas and approaches are free;
  copyrighted text (books, proprietary rules) is not.
- Write rules from **public standards**: OWASP Top 10, CWE, OWASP Cheat Sheets, OpenSSF guides.
- Prefer writing everything from scratch. MIT-licensed projects (gitleaks, slopcheck) may serve as
  inspiration; if any pattern is ever adapted, include their MIT notice in `NOTICE`.
- Semgrep registry rules: never copy or redistribute.
- Project license: MIT.

## 7. Coverage goal

Covering "all vulnerabilities" is impossible (CWE has 900+ entries and some flaws, like business
logic or missing authorization, cannot be detected by reading code). The realistic plan:

1. Phase 1 — most common AI mistakes (the rules above, secrets, hallucinated packages)
2. Phase 2 — full OWASP Top 10
3. Phase 3 — full CWE Top 25
4. Then — community-requested rules

Keep a **coverage table in the README** showing which OWASP / CWE items are covered.

## 8. Competitive landscape (researched Dec 2026)

Similar tools exist, but none combine all of this:

| Project | What it does | Difference |
|---|---|---|
| semgrep/guardian | Semgrep plugin for Claude Code | Only Semgrep; requires Semgrep |
| cdmx-in/security-review | Skill that runs many scanners, then AI verifies each finding | Spends tokens; manual, not automatic per edit |
| agent-guard | Secret-leak guardrails | Secrets only |
| agentlint | Local guardrails with own rules | No package hallucination checks; not token-focused |
| Snyk Studio, SonarQube, GitGuardian | Commercial hooks/plugins | Paid / account required |

**Differentiators:** free, open source, 100% local, our own engine with zero dependencies,
automatic per edit, three detector types in one, designed explicitly to minimize tokens.

## 9. Testing strategy

- Unit tests for stdin parsing, file filtering, formatter and each detector.
- **Per-rule tests:** at least one vulnerable example that must be caught and one safe example
  that must NOT be flagged.
- Example vulnerable files in `examples/` (SQL injection, hardcoded key, fake package).
- End-to-end manual checklist with a real Claude Code session.
- **Token benchmark:** same tasks without the guard, with zero-token-guard, and with a skill-based
  AI review. Publish the numbers in the README — this is the main proof of value.
- Performance target: a few seconds max per edit on a normal laptop.
- CI on Windows, macOS and Linux (GitHub Actions: ruff + pytest).

## 10. Suggested repository structure

```
zero-token-guard/
├── src/zero_token_guard/
│   ├── __init__.py
│   ├── cli.py            # install / uninstall / doctor / hook / scan
│   ├── hook.py           # stdin JSON -> paths -> detectors -> exit code
│   ├── config.py
│   ├── formatter.py      # compact messages, masking
│   ├── detectors/
│   │   ├── secrets.py
│   │   ├── personal_data.py
│   │   ├── common/       # what the rules of several languages share
│   │   ├── python/       # one file for each family of rules
│   │   ├── javascript/   # JavaScript and TypeScript, with the same families
│   │   └── packages/     # invented packages and known vulnerabilities
│   └── runner.py         # reads each file once, runs all detectors
├── tests/
├── examples/
├── docs/ (hooks-notes.md, rules.md)
├── README.md (English) and README.es.md (Spanish, later)
├── CONTRIBUTING.md, NOTICE, LICENSE (MIT)
└── .github/workflows/ci.yml
```

## 11. Roadmap (milestones)

0. Project setup — structure, NOTICE, README, CONTRIBUTING, CI
1. Core hook — hook research, stdin parsing, file filtering, detector interface + single-pass
   runner, compact output, exit codes, safe failure, dedup/ignores, severity, privacy
2. Built-in detectors — secrets, personal data, hallucinated packages, Python rules, JS/TS rules,
   rule metadata, rule tests
3. Configuration, installer and pre-commit — config, install/uninstall, project vs global, doctor,
   scan, pre-commit check, commit email check, Windows
4. Minimal CLAUDE.md snippet
5. Testing and measurement — examples, unit tests, e2e checklist, token benchmark, performance
6. Documentation and launch — rules docs, coverage table, demo GIF, FAQ, Spanish README,
   v0.1.0, PyPI, launch posts
7. Future — full OWASP Top 10 and CWE Top 25, own vulnerable-dependency checker (OSV),
   other agents

The full list of 49 unassigned tasks is in `.github/backlog/zero-token-guard-issues.md`.
`.github/backlog/create_issues.py` turns it into real GitHub milestones, labels and issues, in
order. GitHub issue numbers match the backlog numbers only on a repo with no previous issues or
pull requests; the script refuses to run on a repo that already has them (unless `--force`), stops at the first
error and prints the real mapping. **Always use the real GitHub number in `Closes #N`.**

## 12. Instructions for the AI assistant working on this repo

- Start with **"Research Claude Code hooks and document findings"**: confirm the real hook input
  format and exit-code behavior in the official docs before writing the core logic.
- Work in **small, focused pull requests**, one issue at a time. Reference the issue (`Closes #N`).
- Python 3.11+, standard library only. Never add external scanners as dependencies or call
  them from the code. Dev tools only: `pytest`, `ruff`.
- Every new rule ships with tests (vulnerable + safe examples).
- Never copy code/text without rights; credit inspirations in `NOTICE`.
- Keep output to Claude minimal; never print full secrets; never send user code over the network.
- Never make the hook block or crash the user's session on internal errors.
- Documentation and code comments in English.

## 13. Team

Built by Poll Garro Vargas ([@1Paul2](https://github.com/1Paul2)) and a friend, computer
engineering students at Tecnológico de Costa Rica. Tasks are unassigned issues; anyone picks one
and comments before starting.
