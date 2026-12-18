# zero-token-guard

**English** | [Español](README.es.md)

**Security for AI coding agents that costs zero tokens when your code is clean.**

![Demo: Claude writes an SQL query with an f-string, zero-token-guard reports SQL injection, Claude switches to a parameterized query, and the next edits produce no output](docs/demo.svg)

> **Status: first release (0.1.0).** It works and is tested on Windows, macOS and Linux, but
> it is young: please report anything that looks wrong in the [issues](https://github.com/1Paul2/zero-token-guard/issues).
> What changed in each version is in the [changelog](CHANGELOG.md).

AI coding agents such as Claude Code write code fast, but they also introduce vulnerabilities
(SQL injection, hardcoded API keys, `shell=True`, disabled TLS checks...) and sometimes invent
packages that do not exist. Asking the AI to review its own code spends tokens on every check.

zero-token-guard runs **locally**, right after the agent edits a file or runs a command that
changes files, and checks only those files with deterministic detectors. No AI is involved in
the check, so a clean edit costs nothing.

## Install

zero-token-guard needs Python 3.11 or newer and has no dependencies.

```bash
pip install zero-token-guard     # or: pipx install zero-token-guard
zero-token-guard install         # add the hook to this project (see below for --global)
zero-token-guard doctor          # check that everything is in place
```

## How it works

```
Claude edits a file, or runs a command that changes files
      |
      v
Claude Code runs the zero-token-guard hook automatically
      |
      v
Built-in detectors scan ONLY those files, locally
      |
      +-- clean    -> no output -> Claude never notices -> 0 tokens
      |
      +-- problem  -> one short message, e.g.
                      app.py:42  SQL injection (CWE-89): use parameterized queries
                      -> Claude fixes it -> the hook checks again
```

Before Claude finishes, every file changed in the session is checked once more, so a problem
that was ignored is fixed or explained to you.

It is not a server or a background program: the hook runs for a moment after each edit or
command and exits.

## Benchmark

Six realistic coding tasks, given to Claude Code (Haiku) 3 times in each setup, 72 sessions
in all ([method and full results](docs/benchmark.md)):

| Setup | Cost per task, compared with no guard | Runs with a vulnerability left |
|---|---|---|
| No guard | - | 3 of 18 |
| zero-token-guard hook only | +14% | **0 of 18** |
| zero-token-guard hook + `CLAUDE.md` rules (default) | +41% | **0 of 18** |
| AI security review (prompt) | +72% | 0 of 18 |

When the hook found nothing (15 of 18 runs), the session cost about the same as with no
guard. Tokens are spent only to fix a real problem. Most of the extra cost of the default install
comes from the `CLAUDE.md` rules, which make Claude write more careful code; `install
--no-claude-md` installs the hook alone.

## Features

- **Three built-in detectors**, with no external tools required:
  - secrets and personal data (API keys, tokens, passwords, personal emails...), always masked
    in the output;
  - hallucinated packages in `requirements.txt`, `pyproject.toml`, `package.json`, `Pipfile`,
    `setup.py`, `setup.cfg`, scripts with inline metadata, `Cargo.toml`, `go.mod`, `Gemfile`,
    `composer.json`, the `!pip install` lines of notebooks and the packages that MCP server
    lists start with `npx` and `uvx`, and
    pinned versions with known vulnerabilities (from the public [OSV](https://osv.dev)
    database), also the indirect ones listed in lockfiles, and install scripts that download
    and run code. `pip install`, `npm install` and similar commands are checked **before**
    they run;
  - vulnerability rules for Python (also in Jupyter notebooks) and JavaScript/TypeScript (also
    inside `.vue`, `.svelte`, `.astro` and `.html` files, and in scripts without an extension
    that start with `#!/usr/bin/env python3` or `node`), mapped to CWE and OWASP Top 10, and values that HTML
    templates (Jinja2, Django, EJS, Handlebars, Blade, ERB) insert without escaping. The
    arguments that an AI model gives to the tools of an MCP server count as input too;
  - vulnerability rules for PHP, with Laravel, Symfony and WordPress: SQL and command
    injection, cross-site scripting, unsafe `unserialize`, files chosen by the user;
  - vulnerability rules for Go (net/http, gin, echo, fiber, GORM): SQL and command injection,
    HTML with input, paths and addresses of the user, and `InsecureSkipVerify`;
  - vulnerability rules for Java and Kotlin (Spring, servlets, JDBC, JPA) and C# (ASP.NET Core,
    Entity Framework, Dapper): SQL and command injection, unsafe deserialization, XML
    parsers that read external entities, and certificate checks that accept every server;
  - vulnerability rules for Ruby and Rails: SQL and command injection, `html_safe` and `raw`
    with input, `Marshal.load`, `send` and `constantize` of the request, `params.permit!` and
    CSRF protection turned off;
  - rules for GitHub Actions workflows: script injection, code of a pull request run with
    secrets, actions that can change, and secrets in logs and command lines;
  - rules for Dockerfiles, Compose and Kubernetes: downloaded scripts, privileged
    containers, the Docker socket, host namespaces and open database ports;
  - rules for Supabase migrations: tables without row level security, policies open to
    everyone, and functions that run with their owner's rights;
  - rules for Firebase security rules (Firestore, Storage, Realtime Database): data open to
    everyone, the "test mode" of the console, and writes allowed to any signed-in user;
  - rules for Terraform (AWS, Google Cloud, Azure): administration and database ports open to
    the internet, public buckets, databases with a public address and policies that allow
    everything;
  - rules for shell and PowerShell scripts: downloaded scripts that are run, `eval` of the
    arguments, `chmod 777` and certificate checks turned off;
  - rules for agent settings (`.claude/settings.json`, `.mcp.json`, `.vscode/tasks.json`):
    hooks that download code, an API address that is not the official one, MCP servers that
    start without asking or over `http://`, and permission to run any command;
  - text that people cannot see and an AI model can, in any file (`CLAUDE.md`, skills, code),
    and characters that make code look different from what it does.
- **Zero tokens when clean**, and a single short message when there is a real problem.
- **Pre-commit check** for code you write or paste yourself, plus a warning when your commits
  would publish a personal email address.
- **One-command installer** (`zero-token-guard install`) that adds the hook without breaking
  your existing Claude Code settings, and a `doctor` command to check the setup.
- **Private by design**: your code never leaves your machine; only package names (and pinned
  versions) are sent to the public package registries (PyPI, npm, crates.io, RubyGems,
  Packagist) and OSV.
- Python standard library only, on Windows, macOS and Linux.

## Privacy

zero-token-guard is built so that it can never leak what it protects:

- **Your code never leaves your machine.** Every check runs locally.
- **The only network traffic** is the name (and, for known-vulnerability checks, the version)
  of the packages listed in your dependency files, in your MCP server lists (`npx`, `uvx`), or
  in a command that installs them, sent to
  the public registries (PyPI, npm, crates.io, RubyGems and Packagist) to check that they
  exist, and to the public [OSV](https://osv.dev) database to look up known vulnerabilities.
  Go modules are only looked up in OSV. A command or a file that uses a private registry
  (a private index in a `Pipfile`, a private `source` in a `Gemfile`, `repositories` in a
  `composer.json`, a `git` or `path` dependency) is not checked, so its names are not sent. No file content, no paths, no
  telemetry. A test makes sure no other part of the code can use the network.
- **Secrets are never printed in full.** The message sent to Claude contains only the location
  and the rule (`config.py:3  ZTG-SEC-001 AWS access key (CWE-798)  ...`), never the value.
  Where a value has to be shown, it is masked: `AKIA****PLE`.
- **Warnings** name the check that failed and the type of error, never the error text.
- **The only files it writes** are small caches in your user cache folder, outside the
  repository: hashes of findings already reported in the current session (so they are not
  repeated) and the paths, inside the project, of the files changed in it, the registry
  answers for package names (exists or not, first release date) and the OSV answers for pinned
  versions (advisory IDs), and for 5 minutes after a failed lookup, the time until which the
  network checks are skipped. A short record of the checks that failed has the date, the check
  and the type of error, for `doctor`. They never store code or secrets.

## Installing the hook

Choose whether the guard protects one project or all of them:

```bash
zero-token-guard install            # this project: .claude/settings.json (same as --project)
zero-token-guard install --global   # every project: ~/.claude/settings.json
```

On Windows, `~` is your user folder (`C:\Users\<you>`). If you set `CLAUDE_CONFIG_DIR`,
`--global` uses `settings.json` in that folder, as Claude Code does. Install it in only one
of the two places: if it is in both, it runs twice each time, and the command warns you.

The command adds the hook and leaves everything else in the settings file alone:

- If the file does not exist, it is created.
- If it already has settings or other hooks, they are kept as they are, and a backup of the
  old file is saved next to it (`settings.json.<date>-<time>.bak`).
- If the hook is already there, nothing changes, so running the command twice is safe. An
  entry from an earlier version is updated with the checks around shell commands.
- A file that is not valid JSON is never touched. Fix it first, then run the command again.

The hook runs as `zero-token-guard hook`. If `zero-token-guard` is not on your PATH (for
example, you installed it in a virtual environment that is not activated), the full path to
the program is used instead, and you get a note: Claude Code repeats the command before every
report, so the short form costs fewer tokens.

`install` also adds a short set of security rules (about 20 lines) to `CLAUDE.md`: the
project's, or with `--global` the one in `~/.claude/`. Claude reads them at the start of
every session, so many problems are never written and never need a report. They go between
`<!-- zero-token-guard:start -->` and `<!-- zero-token-guard:end -->` markers; the rest of
the file is not touched, and running `install` again only updates the text between the
markers. Use `--no-claude-md` to skip this. The rules are based on the OpenSSF
[Security-Focused Guide for AI Code Assistant Instructions](https://best.openssf.org/Security-Focused-Guide-for-AI-Code-Assistant-Instructions)
(see [NOTICE](NOTICE)).

To remove it:

```bash
zero-token-guard uninstall            # this project (same as --project)
zero-token-guard uninstall --global   # the user settings
```

Only the zero-token-guard hook and the block between the markers in `CLAUDE.md` are
removed; every other setting, hook and line stays. A file that held nothing else is deleted,
so the project looks as it did before `install`. If nothing is installed, nothing changes.

### Other agents: Codex and Gemini CLI

The same `zero-token-guard hook` command also works as a hook for OpenAI Codex (after
`apply_patch`) and Gemini CLI (after `write_file` and `replace`). The installer only
configures Claude Code for now. Add the hook by hand, with the settings shown in
[docs/other-agents.md](docs/other-agents.md), which also explains what was checked for each
agent.

## Pre-commit check

The Claude Code hook only sees the files Claude changes. To also check what you write or
paste yourself, add the pre-commit check to a git repository:

```bash
zero-token-guard install --git-hook     # run it in the repository
zero-token-guard uninstall --git-hook   # remove it
```

Before every `git commit`, it scans exactly what the commit records (`scan --staged`, see
below) and checks the commit email. If it finds a problem, the commit stops with the list;
fix it, or skip the check once with `git commit --no-verify`.

- An existing pre-commit hook is kept: it is renamed `pre-commit.before-zero-token-guard`
  and runs first. `uninstall --git-hook` puts it back.
- If zero-token-guard is not installed on the machine, or the scan cannot run, the commit
  goes through with a warning. The check never locks you out of your own repository.
- It works with Git for Windows, macOS and Linux, and follows `core.hooksPath`.

With the [pre-commit framework](https://pre-commit.com), add this to
`.pre-commit-config.yaml` instead:

```yaml
- repo: https://github.com/1Paul2/zero-token-guard
  rev: <a release tag>
  hooks:
    - id: zero-token-guard
```

## Checking the setup

```bash
zero-token-guard doctor
```

It prints one line per check, with a one-line fix under each warning:

```text
OK    version: zero-token-guard 0.1.0, Python 3.12.4
OK    Claude Code hook: installed (this project: .claude/settings.json)
--    pre-commit check: not installed (optional)
      fix: zero-token-guard install --git-hook
OK    config: no .zero-token-guard.toml found, defaults used
OK    detectors: all 16 on
OK    package registries: PyPI and npm answered
OK    vulnerability database: OSV answered
OK    commit email: noreply or allowed address
```

It checks whether the Claude Code hook is installed in this project, globally, or in both,
and whether the program it runs still exists. It also checks the pre-commit check, the config
file, the active detectors, the package registries and OSV (by asking about one well-known
package name and version, nothing else) and the commit email. The exit code is 1 when something needs attention.
What each warning means, and what to try when the hook does not run, is in
[docs/faq.md](docs/faq.md#troubleshooting).

## Manual scans

The same detectors can run outside Claude Code, on demand or in CI:

```bash
zero-token-guard scan                        # the current folder
zero-token-guard scan src app.py             # files and folders
zero-token-guard scan --staged               # what `git commit` would record
zero-token-guard scan --min-severity medium  # also report medium findings
zero-token-guard scan --agent-config         # only agent settings and instructions: run it
                                             # before opening someone else's project with one
zero-token-guard scan --format json          # for other tools
zero-token-guard scan --format sarif --output results.sarif   # for GitHub code scanning
```

A manual scan lists every finding with its severity, never hides a finding it already
reported, and has no time limit. The config file (below) still applies.

`--format json` and `--format sarif` (SARIF 2.1.0) are built from the same fixed text as the
list for people: rule, CWE, OWASP category, fix and place. The matched code is never written,
so a report never holds a secret. The exit codes are the same in every format. To see the
findings in the Security tab of a GitHub repository:

```yaml
- run: zero-token-guard scan --format sarif --output results.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

| Exit code | Meaning |
|---|---|
| `0` | No problems found. |
| `1` | Problems found (the list is on standard output). Use it to fail a CI job. With `--staged`, also when the commit email check is set to `block`. |
| `2` | The scan could not run: wrong arguments, a path that does not exist, or `--staged` outside a git repository. |

### Commit email check

Every commit records your email, and once it is pushed to GitHub anyone can read it. With
`--staged`, the scan also checks the email git will use (`git config user.email`, or the
`GIT_AUTHOR_EMAIL` / `GIT_COMMITTER_EMAIL` variables). If the repository has a GitHub remote
and the address is not your private `@users.noreply.github.com` one, you get a 3-line
warning with the fix. The address is shown masked.

By default it only warns and never stops a commit. Use `[commit-email]` in the config file
to make it block the commit, turn it off, or allow addresses meant to be public.

## Configuration

Everything works without a config file. To change a setting, create `.zero-token-guard.toml`
in the project root (or in your home folder, to use it for every project). The project file
is used first; every setting is optional.

```toml
min_severity = "high"    # lowest severity reported: low, medium, high or critical
max_findings = 5         # findings listed in one message; the rest are counted as "+N more"
max_file_size = 1000000  # bytes; larger files are skipped
time_budget = 5          # seconds the hook may spend on one edit (up to 15)
repeat_limit = 2         # times the same finding is reported per session; 0 = every time
review_at_end = true     # check the changed files once more before Claude finishes
ignore = ["generated/", "*.min.js", "docs/legacy/"]  # files and folders never scanned

[detectors]              # every built-in detector is on by default
secrets = true
personal-data = true
packages = true          # uses the network: package names only
vulnerabilities = true   # uses the network: names and pinned versions only
sources = true           # where the packages come from (offline)
python = true
javascript = true
php = true
go = true
java = true              # Java and Kotlin
csharp = true
ruby = true
templates = true         # HTML templates (Jinja2, Django, EJS, Handlebars...)
workflows = true         # GitHub Actions workflows
containers = true        # Dockerfile, Compose and Kubernetes files
supabase = true          # Supabase migrations (row level security)
firebase = true          # Firebase security rules
terraform = true         # Terraform files
shell = true             # shell and PowerShell scripts
agent-config = true      # agent settings (.claude, .mcp.json, tasks.json)
hidden-text = true       # invisible characters, also in CLAUDE.md and skills

[personal-data]
allow = ["me@mycompany.com", "mycompany.com"]  # addresses or domains meant to be public

[commit-email]
mode = "warn"            # warn, block or off
allow = ["me@mycompany.com"]
```

| Setting | Default | What it does |
|---|---|---|
| `min_severity` | `"high"` | Findings below this severity are not reported. Medium rules (phone numbers, JSON Web Tokens) need `"medium"`. |
| `max_findings` | `5` | How many findings one message lists (1 to 100). Fewer findings means fewer tokens. |
| `max_file_size` | `1000000` | Files larger than this many bytes are skipped. |
| `time_budget` | `5` | Seconds the hook may spend on one edit. Checks still running are skipped, never the edit. |
| `repeat_limit` | `2` | After reporting the same finding this many times in a session, the hook stays silent about it. `0` reports it every time. Manual scans and the pre-commit check always report everything. |
| `review_at_end` | `true` | Before Claude (or a subagent) finishes, the files changed in the session are checked once more. Claude continues only once for the same finding, to fix it or to explain it. |
| `ignore` | `[]` | Patterns of files never scanned. Without `/` they match any file or folder name (`*.min.js`, `vendor`); with `/` they match the path from the project root (`generated/`, `src/legacy/*.py`). |
| `[detectors]` | all `true` | Turn a built-in detector off with `false`. |
| `[personal-data] allow` | `[]` | Email addresses or whole domains that are meant to be public and must not be reported. |
| `[commit-email] mode` | `"warn"` | What to do when your git email would publish a personal address: `warn`, `block` the commit, or `off`. |
| `[commit-email] allow` | `[]` | Commit email addresses that are meant to be public. |

A broken config file never stops the tool: a file that is not valid TOML is ignored, a
setting with a wrong value keeps its default, and the problem is shown as one short warning
(never in the message Claude receives).

## Coverage

What the built-in rules cover today. Every rule is explained in [docs/rules.md](docs/rules.md).

"Covered" means that at least one rule looks for the weakness, not that every form of it is
found. [docs/detection.md](docs/detection.md) shows what the tool finds and what it misses, on
pairs of vulnerable and safe programs.

<!-- coverage:start (generated by scripts/generate_docs.py) -->

**OWASP Top 10:2025**: 10 of 10 categories covered.

| Category | Status | Rules or reason |
|---|---|---|
| A01 Broken Access Control | Covered | [58 rules](docs/rules.md): ZTG-AGT ×1, ZTG-CS ×3, ZTG-FB ×3, ZTG-GHA ×1, ZTG-GO ×3, ZTG-JAVA ×5, ZTG-JS ×10, ZTG-PHP ×3, ZTG-PII ×7, ZTG-PY ×8, ZTG-RB ×4, ZTG-SB ×4, ZTG-SEC ×1, ZTG-SH ×1, ZTG-TF ×4 |
| A02 Security Misconfiguration | Covered | [24 rules](docs/rules.md): ZTG-AGT ×1, ZTG-CS ×1, ZTG-CTR ×6, ZTG-GHA ×1, ZTG-JAVA ×1, ZTG-JS ×5, ZTG-PHP ×1, ZTG-PY ×7, ZTG-TF ×1 |
| A03 Software Supply Chain Failures | Covered | [7 rules](docs/rules.md): ZTG-PKG ×6, ZTG-SB ×1 |
| A04 Cryptographic Failures | Covered | [30 rules](docs/rules.md): ZTG-AGT ×1, ZTG-CS ×2, ZTG-GO ×2, ZTG-JAVA ×2, ZTG-JS ×9, ZTG-PHP ×2, ZTG-PY ×9, ZTG-RB ×2, ZTG-SEC ×1 |
| A05 Injection | Covered | [45 rules](docs/rules.md): ZTG-CS ×3, ZTG-GHA ×1, ZTG-GO ×4, ZTG-JAVA ×4, ZTG-JS ×9, ZTG-PHP ×5, ZTG-PY ×11, ZTG-RB ×5, ZTG-SH ×1, ZTG-TPL ×2 |
| A06 Insecure Design | Covered | [8 rules](docs/rules.md): ZTG-JS ×5, ZTG-PHP ×1, ZTG-PY ×2 |
| A07 Authentication Failures | Covered | [64 rules](docs/rules.md): ZTG-CS ×1, ZTG-CTR ×1, ZTG-GO ×1, ZTG-JAVA ×1, ZTG-JS ×8, ZTG-PHP ×1, ZTG-PY ×5, ZTG-RB ×1, ZTG-SEC ×44, ZTG-SH ×1 |
| A08 Software or Data Integrity Failures | Covered | [33 rules](docs/rules.md): ZTG-AGT ×2, ZTG-CS ×1, ZTG-CTR ×2, ZTG-GHA ×3, ZTG-JAVA ×1, ZTG-JS ×4, ZTG-PHP ×2, ZTG-PKG ×4, ZTG-PY ×7, ZTG-RB ×2, ZTG-SH ×2, ZTG-UNI ×3 |
| A09 Security Logging and Alerting Failures | Covered | [ZTG-GHA-006](docs/rules.md#ztg-gha-006-secret-printed-in-a-workflow-log), [ZTG-JS-006](docs/rules.md#ztg-js-006-secret-written-to-a-log), [ZTG-PY-007](docs/rules.md#ztg-py-007-secret-written-to-a-log), [ZTG-PY-053](docs/rules.md#ztg-py-053-text-of-the-request-written-to-a-log-as-it-is) |
| A10 Mishandling of Exceptional Conditions | Covered | [5 rules](docs/rules.md): ZTG-JS ×2, ZTG-PY ×3 |

**[CWE Top 25 (2025)](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html)**: 15 of 25 covered; the other 10 cannot be found reliably by reading Python or JavaScript code (the reason is in the table).

| # | Weakness | Status | Rules or reason |
|---|---|---|---|
| 1 | CWE-79 Cross-site scripting | Covered | [11 rules](docs/rules.md): ZTG-CS ×1, ZTG-GO ×2, ZTG-JAVA ×1, ZTG-JS ×2, ZTG-PHP ×1, ZTG-PY ×1, ZTG-RB ×1, ZTG-TPL ×2 |
| 2 | CWE-89 SQL injection | Covered | [7 rules](docs/rules.md): ZTG-CS ×1, ZTG-GO ×1, ZTG-JAVA ×1, ZTG-JS ×1, ZTG-PHP ×1, ZTG-PY ×1, ZTG-RB ×1 |
| 3 | CWE-352 Cross-site request forgery | Covered | [5 rules](docs/rules.md): ZTG-JAVA ×1, ZTG-JS ×1, ZTG-PY ×2, ZTG-RB ×1 |
| 4 | CWE-862 Missing authorization | Covered | [7 rules](docs/rules.md): ZTG-FB ×3, ZTG-JAVA ×1, ZTG-SB ×3 |
| 5 | CWE-787 Out-of-bounds write | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 6 | CWE-22 Path traversal | Covered | [9 rules](docs/rules.md): ZTG-CS ×1, ZTG-GO ×1, ZTG-JAVA ×1, ZTG-JS ×2, ZTG-PHP ×1, ZTG-PY ×2, ZTG-RB ×1 |
| 7 | CWE-416 Use after free | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 8 | CWE-125 Out-of-bounds read | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 9 | CWE-78 OS command injection | Covered | [8 rules](docs/rules.md): ZTG-CS ×1, ZTG-GHA ×1, ZTG-GO ×1, ZTG-JAVA ×1, ZTG-JS ×1, ZTG-PHP ×1, ZTG-PY ×1, ZTG-RB ×1 |
| 10 | CWE-94 Code injection | Covered | [5 rules](docs/rules.md): ZTG-JS ×1, ZTG-PHP ×1, ZTG-PY ×1, ZTG-RB ×1, ZTG-SH ×1 |
| 11 | CWE-120 Classic buffer overflow | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 12 | CWE-434 Unrestricted upload of dangerous files | Covered | [ZTG-JS-039](docs/rules.md#ztg-js-039-upload-saved-in-a-public-folder-with-the-clients-name), [ZTG-JS-040](docs/rules.md#ztg-js-040-upload-saved-with-the-clients-file-name), [ZTG-JS-041](docs/rules.md#ztg-js-041-upload-without-limits-of-size-or-type), [ZTG-PHP-013](docs/rules.md#ztg-php-013-upload-saved-with-the-name-of-the-client) |
| 13 | CWE-476 NULL pointer dereference | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 14 | CWE-121 Stack-based buffer overflow | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 15 | CWE-502 Deserialization of untrusted data | Covered | [6 rules](docs/rules.md): ZTG-CS ×1, ZTG-JAVA ×1, ZTG-PHP ×1, ZTG-PY ×2, ZTG-RB ×1 |
| 16 | CWE-122 Heap-based buffer overflow | Out of scope | Memory error of C and C++; Python and JavaScript manage memory themselves |
| 17 | CWE-863 Incorrect authorization | Out of scope | Depends on who may do what in the app; the code alone does not show it |
| 18 | CWE-20 Improper input validation | Out of scope | A whole family of checks, not one line; its concrete cases (injection, path traversal, SSRF) have rules |
| 19 | CWE-284 Improper access control | Covered | [ZTG-TF-001](docs/rules.md#ztg-tf-001-administration-or-database-port-open-to-the-internet), [ZTG-TF-004](docs/rules.md#ztg-tf-004-database-reachable-from-the-internet) |
| 20 | CWE-200 Exposure of sensitive information | Covered | [11 rules](docs/rules.md): ZTG-AGT ×1, ZTG-JS ×2, ZTG-PII ×7, ZTG-SEC ×1 |
| 21 | CWE-306 Missing authentication for a critical function | Covered | [ZTG-JS-034](docs/rules.md#ztg-js-034-websocket-without-login), [ZTG-JS-044](docs/rules.md#ztg-js-044-route-that-changes-data-without-a-login-check), [ZTG-PY-040](docs/rules.md#ztg-py-040-websocket-without-login), [ZTG-PY-043](docs/rules.md#ztg-py-043-route-that-changes-data-without-a-login-check) |
| 22 | CWE-918 Server-side request forgery | Covered | [7 rules](docs/rules.md): ZTG-CS ×1, ZTG-GO ×1, ZTG-JAVA ×1, ZTG-JS ×1, ZTG-PHP ×1, ZTG-PY ×1, ZTG-RB ×1 |
| 23 | CWE-77 Command injection | Covered | [8 rules](docs/rules.md): ZTG-CS ×1, ZTG-GHA ×1, ZTG-GO ×1, ZTG-JAVA ×1, ZTG-JS ×1, ZTG-PHP ×1, ZTG-PY ×1, ZTG-RB ×1 |
| 24 | CWE-639 Authorization bypass through a user-controlled key | Out of scope | Depends on who may do what in the app; the code alone does not show it |
| 25 | CWE-770 Resources allocated without limits | Covered | [ZTG-JS-042](docs/rules.md#ztg-js-042-rate-limit-defined-but-never-used), [ZTG-PY-042](docs/rules.md#ztg-py-042-rate-limit-defined-but-never-used) |

<!-- coverage:end -->

## Learn more

- [docs/faq.md](docs/faq.md): common questions (privacy, false positives, skipping a finding,
  Windows) and what to do when the hook does not run.
- [docs/rules.md](docs/rules.md): every rule, with an example and how to fix it.
- [docs/performance.md](docs/performance.md): how long the hook takes after an edit (about
  0.2 seconds for a normal file).
- [PROJECT_BRIEF.md](PROJECT_BRIEF.md): the full design, principles and roadmap.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to set up the project and pick a task.
- [Issues](https://github.com/1Paul2/zero-token-guard/issues): every task is an unassigned
  issue; comment on one before starting it.
- [Discussions](https://github.com/1Paul2/zero-token-guard/discussions): ideas and questions.

## License

[MIT](LICENSE). Projects that inspired the design are credited in [NOTICE](NOTICE).
