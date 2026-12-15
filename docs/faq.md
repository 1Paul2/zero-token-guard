# FAQ and troubleshooting

Answers to the questions people ask before installing, and what to do when something does not
work. If your question is not here, ask in
[Discussions](https://github.com/1Paul2/zero-token-guard/discussions).

- [Questions](#questions)
  - [Why not just ask the AI to write secure code?](#why-not-just-ask-the-ai-to-write-secure-code)
  - [Does it send my code anywhere?](#does-it-send-my-code-anywhere)
  - [Does it cost tokens?](#does-it-cost-tokens)
  - [What if it reports a false positive?](#what-if-it-reports-a-false-positive)
  - [How do I skip a finding?](#how-do-i-skip-a-finding)
  - [Does it see files changed by shell commands?](#does-it-see-files-changed-by-shell-commands)
  - [Why does Claude continue when it was done?](#why-does-claude-continue-when-it-was-done)
  - [Can it undo or block an edit?](#can-it-undo-or-block-an-edit)
  - [It stopped an install I want](#it-stopped-an-install-i-want)
  - [Does it work on Windows?](#does-it-work-on-windows)
  - [Does it work with other agents?](#does-it-work-with-other-agents)
- [Troubleshooting](#troubleshooting)
  - [Reading the doctor output](#reading-the-doctor-output)
  - [The hook does not run](#the-hook-does-not-run)
  - [The hook runs but reports nothing](#the-hook-runs-but-reports-nothing)
  - [The package check is slow](#the-package-check-is-slow)

## Questions

### Why not just ask the AI to write secure code?

You should, and `install` does it for you: it adds about 20 lines of security rules to
`CLAUDE.md`. But an instruction is a request, not a check. The model can still forget it in a
long session, or pick the shortest fix under pressure. Asking the model to review its own code
after every edit does work, but it spends tokens every time, even when the code is clean.

zero-token-guard does both: the rules make problems less likely, and the hook checks every
edit. The check is plain code with fixed rules, so it finds the same problem every time, takes
about 0.2 seconds, and costs nothing when there is nothing to report.

It does not replace a code review or a full security scanner. It catches common, well-known
mistakes in the files that were just changed (see [rules.md](rules.md)), at the moment they are
cheapest to fix.

### Does it send my code anywhere?

No. Every check runs on your machine. The only network traffic is the names of the packages in
your dependency files, in your MCP server lists (`npx`, `uvx`) and in the commands that install
them (and their versions, when they are pinned), sent to the public package registries (PyPI, npm, crates.io, RubyGems and Packagist)
and the public OSV vulnerability database. No file content, no paths, no telemetry. A test makes sure
no other part of the program can use the network. Details are in the README's
[Privacy](../README.md#privacy) section.

To use no network at all, turn off the two detectors that use it in `.zero-token-guard.toml`:

```toml
[detectors]
packages = false
vulnerabilities = false
```

### Does it cost tokens?

Not when the edit is clean: the hook ends quietly and the model never sees it. When it finds
something, the model gets one short line per finding, such as:

```text
app.py:4  ZTG-PY-003 OS command injection (CWE-78)  pass the command as a list without shell=True, e.g. subprocess.run(['ls', path])
```

One message lists at most 5 findings (`max_findings`), and the same finding is reported at most
twice per session (`repeat_limit`), so a problem the model cannot fix does not keep costing
tokens. The `install` rules in `CLAUDE.md` are read once at the start of each session.

### What if it reports a false positive?

A false positive is a report about code that is actually safe. You have several options, from
the narrowest to the widest:

1. **Skip that one line** with an ignore comment (next question). This is usually the right
   choice: it also tells the next reader that the risk was checked.
2. **Skip a file or folder** with `ignore` in the config file, for example generated code:
   `ignore = ["generated/", "*.min.js"]`.
3. **Allow public addresses** that the personal-data detector reports:
   `[personal-data] allow = ["me@mycompany.com"]`.
4. **Turn a whole detector off** in `[detectors]` (not recommended).

Please also [open an issue](https://github.com/1Paul2/zero-token-guard/issues) with the rule ID
and a few lines of code that trigger it. Never paste real secrets or private code: a made-up
example that shows the same problem is enough. New rules are tried on large open-source
projects to keep false positives rare, but an example from real use is what helps fix a rule
for everyone.

### How do I skip a finding?

Add a comment with `ztg-ignore:` and the rule ID or the CWE, on the flagged line or on the line
above it:

```python
cursor.execute(query)  # ztg-ignore: ZTG-PY-001
```

```javascript
// ztg-ignore: ZTG-JS-002, CWE-79
element.innerHTML = trustedHtml;
```

The rule must be named: a bare `ztg-ignore` skips nothing, so the comment can never hide a
different problem on the same line. The rule ID is the `ZTG-...` code in the message; every
rule is listed in [rules.md](rules.md).

Findings below `min_severity` (high by default) are not reported at all. Set
`min_severity = "medium"` to see more, or `"critical"` to see fewer.

### Does it see files changed by shell commands?

Yes. After each `Bash` or `PowerShell` command, the hook looks for the files that command
changed (with `git status` and their dates) and scans them like any other edit. A command that
changes nothing, such as `ls` or a test run, ends silently in about 0.1 seconds.

Some changes are not seen at that moment: commands that fail or run in the background, and
everything after the 50 most recent files. They are checked before Claude finishes (next
question). Two kinds are never seen by the hook: files that git ignores, such as build output,
and files that the same command already committed.

The [pre-commit check](../README.md#pre-commit-check) covers everything that is committed.

If you installed an earlier version, run `zero-token-guard install` again (with `--global` if
you used it). `zero-token-guard doctor` tells you when this is needed.

### Why does Claude continue when it was done?

Before Claude finishes, the hook checks once more every file changed in the session. If a problem
is still there, Claude gets the list and continues, to fix it or to tell you why it stays. When
nothing is left there is no output and no cost.

It happens at most once for the same finding, so you can always finish. Files that changed before
the session are not checked. To turn it off, set `review_at_end = false` in
`.zero-token-guard.toml`.

### Can it undo or block an edit?

No. The hook runs after the edit is saved, and its only effect is the message the model reads.
The model usually fixes the problem in its next step, and the hook checks the fixed file again.
The optional pre-commit check (`zero-token-guard install --git-hook`) is different: it can stop
a commit that contains a finding. See the README's
[Pre-commit check](../README.md#pre-commit-check) section.

If anything goes wrong inside the hook (a bug, a broken config file, a check that runs out of
time), it ends quietly and the edit stays as it was. It never breaks the session.

Commands that install packages are the exception: those are stopped before they run, because an
install script runs at once (next question).

### It stopped an install I want

Before `pip install`, `npm install`, `npx`, `uv add` and similar commands, the hook checks the
packages in the command. It stops the command only when a package does not exist, is very new,
has a name one typo away from a popular one, or is pinned to a version with known
vulnerabilities. The model gets the reason and usually corrects the name.

If the package is the one you want, tell the model so. The same command runs with a comment that
names the rule:

```bash
npm install our-new-package   # ztg-ignore: ZTG-PKG-002
```

Without network, the command always runs. Nothing is checked, and no name is sent anywhere, when
the package may come from a private registry: an option such as `--index-url` or `--registry`, an
environment variable such as `PIP_INDEX_URL`, or a setting in `.npmrc`, `pip.conf`, `uv.toml` and
similar files. Local paths, git addresses and packages of your own workspace are skipped too.

To turn this check off, set `packages = false` and `vulnerabilities = false` in `[detectors]`.

### Does it work on Windows?

Yes. The main developer uses Windows, and every test runs on Windows, macOS and Linux on each
change. Claude Code runs hooks in Git Bash, or in PowerShell when Git Bash is not installed;
both are tested, as are paths with spaces and accents, CRLF line endings and files saved with a
byte order mark. Everything that was checked, and how, is in
[windows-checklist.md](windows-checklist.md).

On Windows, `~` in this documentation means your user folder (`C:\Users\<you>`).

### Does it work with other agents?

Codex and Gemini CLI have similar hooks, and the same `zero-token-guard hook` command works for
them with a manual setup. Cursor is not supported yet. See [other-agents.md](other-agents.md).

## Troubleshooting

Start with:

```bash
zero-token-guard doctor
```

### Reading the doctor output

`doctor` prints one line per check. The first word is the result:

| Result | Meaning |
|---|---|
| `OK` | Works. |
| `WARN` | Needs attention. The `fix:` line under it says what to do. |
| `--` | Not used or optional, for example the pre-commit check, or the commit email check outside a git repository. Nothing to fix. |

The exit code is 1 when there is at least one `WARN`, so you can use it in scripts.

| Line | Common warning | What to do |
|---|---|---|
| `Claude Code hook` | `not installed` | Run `zero-token-guard install` (this project) or `install --global` (every project). |
| `Claude Code hook` | `installed in this project and globally` | It runs twice after each edit. Keep one: `zero-token-guard uninstall` removes the project one. |
| `Claude Code hook` | `the program it runs was not found` | The program moved, for example a virtual environment was deleted. Run `uninstall`, then `install` again, with the same `--global` flag if you used it. |
| `Claude Code hook` | `disableAllHooks is on` | Claude Code runs no hook while this setting is on. Remove it from the file the line names. A policy of your organization can do the same, and `doctor` does not see it. |
| `hook test` | `a file with a known problem was not reported` | The hook is in the settings and does not work. Reinstall the tool, and run `doctor` again. |
| `Claude Code hook` | an error about the settings file | The file is not valid JSON. Fix it (the message names it), then run `doctor` again. |
| `config` | a setting with a wrong value | The setting keeps its default. Fix the line the warning names. |
| `detectors` | `all turned off` | Nothing is checked. Remove `[detectors]` from the config file. |
| `package registries` / `vulnerability database` | `did not answer` | Your machine could not reach the package registries or OSV: no internet, a proxy, or a firewall. Only the package checks are skipped; everything else works offline. |
| `commit email` | a personal address | Your commits would publish it on GitHub. Use your noreply address (the fix line shows how). |

### The hook does not run

You edit a file with a known problem and the model says nothing about it. Check, in order:

1. **Run `zero-token-guard doctor`.** It shows whether the hook is installed, where, and
   whether it works: it runs the hook on a file with a known problem. The line `failed checks`
   appears when a check failed or ran out of time in the last 7 days.
2. **Restart the Claude Code session.** Claude Code usually notices changes to its settings
   files, but not always. A new session always reads them.
3. **Accept the workspace trust dialog.** In interactive sessions, Claude Code runs no hooks
   in a folder until you trust it.
4. **Look at the hooks Claude Code loaded.** Type `/hooks` in Claude Code. You should see
   `zero-token-guard hook` under `PostToolUse`.
5. **Run the hook by hand**, in the project folder, with a file that has a problem. In Git
   Bash, macOS or Linux:

   ```bash
   echo '{"hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":"app.py"}}' | zero-token-guard hook; echo "exit $?"
   ```

   In PowerShell:

   ```powershell
   '{"hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":"app.py"}}' | zero-token-guard hook; "exit $LASTEXITCODE"
   ```

   `exit 2` with a message means the hook works, and the problem is in how Claude Code starts
   it. `exit 0` with nothing printed means the file is clean, or skipped (next section).
6. **Watch Claude Code run it.** Start Claude Code with `claude --debug=hooks` to see each
   hook it runs, its exit code and its output.

If it still does not run, [open an issue](https://github.com/1Paul2/zero-token-guard/issues)
with your operating system, the `doctor` output and the `--debug=hooks` lines about
zero-token-guard. Remove any secrets and file contents before posting.

### The hook runs but reports nothing

The hook only reports what it should, so silence usually has a reason:

- **The finding is below `min_severity`.** Only high and critical findings are reported by
  default. Medium rules (phone numbers, JSON Web Tokens) need `min_severity = "medium"`.
- **It was already reported twice in this session.** After `repeat_limit` reports (2 by
  default), the hook stays silent about the same finding. A new session starts again.
- **A shell command changed the file** in one of the few ways the hook cannot see. See
  [Does it see files changed by shell commands?](#does-it-see-files-changed-by-shell-commands)
- **The file was skipped.** Files are not scanned when they are in an excluded folder
  (`node_modules`, `.venv`, `dist`, `build`, `.git` and similar), match `ignore` in the config,
  are larger than `max_file_size` (1 MB by default), or are binary.
- The line has a Python syntax error, or syntax that is newer than the Python that runs the hook.
  The code around that line is not checked, and the rest of the file is. `zero-token-guard scan`
  says which line it is. The hook does not mention it to Claude, since a half-written file is
  normal. If the broken line is the one that makes the code safe, such as the one that gives a
  fixed value to a variable, the next lines may be reported until it is fixed.
- **A `ztg-ignore` comment** on the line or the line above names that rule.
- **There is no rule for it.** The hook checks common, well-known mistakes, not everything.
  [rules.md](rules.md) lists what is checked.

A manual scan has no severity threshold with `--min-severity low` and never hides a finding
it already reported, so it shows whether a rule matches at all:

```bash
zero-token-guard scan app.py --min-severity low
```

### The package check is slow

Editing `requirements.txt`, `pyproject.toml` or `package.json`, or running a command that
installs packages, makes the hook ask PyPI, npm and OSV about those packages:

- **Online, first time:** about 1 to 2 seconds for 20 to 30 packages. A lockfile asks OSV
  about up to 1,000 versions, in four requests at the same time: 1 to 2 seconds the first
  time.
- **Online, after that:** about 0.2 seconds. The answers are cached: a week for packages that
  exist, a day for missing packages and for vulnerabilities.
- **Offline:** about 2 seconds for the first edit, while the first lookup waits for its
  timeout. Then the hook remembers for 5 minutes that the servers cannot be reached, so the
  next edits take about 0.2 seconds. Run `zero-token-guard doctor` when you are back online
  to check again at once.

Other files never use the network. The numbers, and how to measure them on your machine, are in
[performance.md](performance.md).

If it is still too slow for you:

- Lower `time_budget` (seconds per edit, 5 by default). Checks that run out of time are skipped,
  never the edit.
- Or turn off `packages` and `vulnerabilities` in `[detectors]` while you work offline. The
  pre-commit check and `zero-token-guard scan` can still check your dependencies later.
