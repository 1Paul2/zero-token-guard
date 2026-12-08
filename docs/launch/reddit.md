# Reddit

**Title:** I built a Claude Code hook that checks every edit for security problems and costs
zero tokens when the code is clean

**Body:**

I'm a computer engineering student, and I kept seeing AI agents write the same mistakes:
SQL built with f-strings, `shell=True`, API keys in code, packages that don't exist. Asking
the model to review its own code works, but it spends tokens on every edit, even when
nothing is wrong.

So I built **zero-token-guard**, an open-source hook for Claude Code (it also works with
Codex and Gemini CLI, with a manual setup). After each edit it scans only the file that changed, locally, with
fixed rules, no AI:

- clean edit: no output, Claude never sees it, 0 tokens;
- problem: one short line, e.g.
  `db.py:3  ZTG-PY-001 SQL injection (CWE-89)  use a parameterized query...`,
  and Claude fixes it.

53 rules: secrets, personal data, hallucinated or vulnerable packages (OSV), and Python /
JS rules for injection, XSS, path traversal, SSRF and more, mapped to CWE and OWASP Top 10.
Your code never leaves your machine. Python standard library only, Windows/macOS/Linux.

I measured it: 6 coding tasks x 4 setups x 3 runs, 72 real Claude Code sessions (Haiku):

| Setup | Cost vs no guard | Runs with a vulnerability left |
|---|---|---|
| No guard | - | 3 of 18 |
| Hook only | +10% | 3 of 18 (a check I've since added) |
| Hook + its CLAUDE.md rules | +41% | 0 of 18 |
| "Review your code for security" prompt | +59% | 1 of 18 |

When the hook found nothing, the session cost the same as with no guard. Most of the extra
cost of the default setup comes from the CLAUDE.md rules, which make Claude write more
careful code. Small one-file tasks and one model, so take the numbers as a first
measurement; the method is in the repo if you want to repeat it.

```
pip install zero-token-guard
zero-token-guard install
```

Repo (with a demo): https://github.com/1Paul2/zero-token-guard

It's version 0.1.0, so I'd love feedback, especially false positives.
