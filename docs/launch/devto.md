---
title: A security check for AI-written code that costs zero tokens when the code is clean
published: false
tags: security, ai, python, opensource
---

AI coding agents are fast, and they repeat a short list of mistakes: SQL built with
string formatting, `subprocess.run(cmd, shell=True)`, API keys pasted into code, `verify=False`,
and packages that do not exist. The usual fix is to ask the model to review its own code.
That works, but you pay for it on every edit, including the many edits where nothing is
wrong.

I wanted the opposite: a check that costs nothing when the code is clean and speaks up only
when there is a real problem. That is **zero-token-guard**, an open-source hook for Claude
Code (it also works with OpenAI Codex and Gemini CLI, with a manual setup).

![Demo: Claude writes an SQL query with an f-string, the hook reports SQL injection, Claude switches to a parameterized query, and the next edits produce no output](https://raw.githubusercontent.com/1Paul2/zero-token-guard/main/docs/demo.svg)

## How it works

Claude Code can run a command after every tool call. zero-token-guard registers one for the
file-editing tools. After each edit it:

1. reads which file was edited from the hook's JSON input;
2. scans only that file, locally, with fixed rules: no AI, no network for code;
3. exits silently if the file is clean, so Claude never sees anything and no tokens are
   spent;
4. otherwise prints one short line per finding and exits with code 2, which Claude Code
   shows to the model:

```text
db.py:3  ZTG-PY-001 SQL injection (CWE-89)  use a parameterized query: execute(sql, params) with placeholders, never string building
```

Claude reads it and fixes the code, and the hook checks the fixed file again.

## What it checks

53 rules, each with a CWE, an OWASP Top 10:2025 category, a severity and a fix hint:

- **Secrets:** cloud, Git hosting, payment and AI API keys, private keys, passwords in code.
  Values are always masked.
- **Personal data:** personal emails, card numbers, national ID numbers.
- **Dependencies:** packages that do not exist (a classic AI hallucination), packages less than
  a month old, typos of popular names, and pinned versions with known vulnerabilities (OSV).
- **Python** (parsed with `ast`) **and JavaScript/TypeScript:** injection, XSS, path
  traversal, SSRF, unsafe deserialization, TLS checks turned off, secrets in logs, error
  details sent to the client.

Every rule is tested on vulnerable and safe examples, and the newer ones were run over about
3 million lines of open-source Python and JavaScript to check for false positives. A false positive is a reason to uninstall a tool like this,
so findings below "high" are not reported by default, the same finding is reported at most
twice per session, and `# ztg-ignore: <rule>` accepts a risk on one line.

## Does it really save tokens?

I measured it. Six small, realistic tasks (a Flask endpoint that reads a table, a ping
helper, a file download route, a URL preview, an Express search page, a report endpoint),
each given 3 times to Claude Code (Haiku) in four setups: 72 sessions.

| Setup | Cost vs no guard | Runs with a vulnerability left |
|---|---|---|
| No guard | - | 3 of 18 |
| Hook only | +14% | 0 of 18 |
| Hook + its CLAUDE.md rules (default install) | +41% | 0 of 18 |
| AI security review (a prompt) | +72% | 0 of 18 |

What I learned:

- **The hook is free when it stays silent.** In the 15 runs where it found nothing, the
  sessions cost about the same as with no guard ($0.0022 vs $0.0021 at API prices).
- **Fixing costs tokens, but only when there is something to fix.** In the other 3 runs
  the hook reported a problem and Claude fixed it. With no guard, the same tasks left
  error stacks sent to the client and a Flask app in debug mode in the code.
- **The CLAUDE.md rules cost more than the hook.** With them Claude writes more careful
  code and more explanation (+41%), and nothing was left. You can install the hook alone
  with `--no-claude-md`.
- **Asking the model to review its own code cost the most:** +72%, five times the extra
  cost of the hook. In an earlier run it also missed a path traversal.
- **The benchmark found a gap, and it is fixed:** in the first run, the hook alone left 3
  Flask apps started with `debug=True`, which it did not check yet. It does now, and this
  run left none.

These are small one-file tasks with one model, so treat them as a first measurement. The
script and the raw data are in the repository if you want to repeat it with your model.

## Privacy

Your code never leaves your machine. The only network traffic is package names (and pinned
versions) sent to PyPI, npm and OSV, and both of those checks can be turned off. A test
makes sure no other part of the code can use the network.

## Try it

It needs Python 3.11+ and has no dependencies:

```bash
pip install zero-token-guard
zero-token-guard install    # this project; --global for every project
zero-token-guard doctor     # check the setup
```

It also has a pre-commit check for code you write yourself, a `scan` command for CI, and a
Spanish README.

Repository: https://github.com/1Paul2/zero-token-guard

This is version 0.1.0. If it reports something wrong, or misses something it should catch,
please open an issue.
