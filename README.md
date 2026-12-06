# zero-token-guard

**Security for AI coding agents that costs zero tokens when your code is clean.**

> **Status: work in progress, not ready for use.** Nothing below is available yet; this page
> describes what is being built. Follow the [milestones](https://github.com/1Paul2/zero-token-guard/milestones)
> to see progress.

AI coding agents such as Claude Code write code fast, but they also introduce vulnerabilities
(SQL injection, hardcoded API keys, `shell=True`, disabled TLS checks...) and sometimes invent
packages that do not exist. Asking the AI to review its own code spends tokens on every check.

zero-token-guard runs **locally**, right after the agent edits a file, and checks only that file
with deterministic detectors. No AI is involved in the check, so a clean edit costs nothing.

## How it works

```
Claude edits a file
      |
      v
Claude Code runs the zero-token-guard hook automatically
      |
      v
Built-in detectors scan ONLY that file, locally
      |
      +-- clean    -> no output -> Claude never notices -> 0 tokens
      |
      +-- problem  -> one short message, e.g.
                      app.py:42  SQL injection (CWE-89): use parameterized queries
                      -> Claude fixes it -> the hook checks again
```

It is not a server or a background program: the hook runs for a moment after each edit and exits.

## Planned features

- **Three built-in detectors**, with no external tools required:
  - secrets and personal data (API keys, tokens, passwords, personal emails...), always masked
    in the output;
  - hallucinated packages in `requirements.txt`, `pyproject.toml` and `package.json`;
  - vulnerability rules for Python and JavaScript/TypeScript, mapped to CWE and OWASP Top 10.
- **Zero tokens when clean**, and a single short message when there is a real problem.
- **Pre-commit check** for code you write or paste yourself, plus a warning when your commits
  would publish a personal email address.
- **One-command installer** (`zero-token-guard install`) that adds the hook without breaking
  your existing Claude Code settings, and a `doctor` command to check the setup.
- **Private by design**: your code never leaves your machine; only package names are sent to
  PyPI/npm to check that they exist.
- Python standard library only, on Windows, macOS and Linux.

## Privacy

zero-token-guard is built so that it can never leak what it protects:

- **Your code never leaves your machine.** Every check runs locally.
- **The only network traffic** is the name (and, for known-vulnerability checks, the version)
  of the packages listed in your dependency files, sent to the public PyPI and npm registries
  to check that they exist. No file content, no paths, no telemetry. A test makes sure no
  other part of the code can use the network.
- **Secrets are never printed in full.** The message sent to Claude contains only the location
  and the rule (`config.py:3  ZTG-SEC-001 AWS access key (CWE-798)  ...`), never the value.
  Where a value has to be shown, it is masked: `AKIA****PLE`.
- **Warnings** name the check that failed and the type of error, never the error text.
- **The only file it writes** is a small cache in your user cache folder, outside the
  repository, with hashes of findings already reported in the current session (so they are
  not repeated). It never stores code or secrets.

## Learn more

- [PROJECT_BRIEF.md](PROJECT_BRIEF.md): the full design, principles and roadmap.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to set up the project and pick a task.
- [Issues](https://github.com/1Paul2/zero-token-guard/issues): every task is an unassigned
  issue; comment on one before starting it.
- [Discussions](https://github.com/1Paul2/zero-token-guard/discussions): ideas and questions.

## License

[MIT](LICENSE). Projects that inspired the design are credited in [NOTICE](NOTICE).
