# Windows checklist (issue #30)

The main developer uses Windows, so every feature must work there as well as on macOS and
Linux. This page lists what was checked on Windows, how, and what was fixed.

**Setup.** Windows 11 Pro, Git for Windows (Git Bash), Windows PowerShell 5.1, Python 3.15,
Claude Code 2.1.337. CI runs the whole test suite on `windows-latest` with Python 3.11 and the
latest Python, next to Ubuntu and macOS.

**Legend.** **CI**: an automated test that runs on every push. **Manual**: checked by hand on
this machine; repeat it before a release.

## Paths and file contents

| Check | How | Result |
|---|---|---|
| Backslash paths in the hook payload (`C:\project\src\app.py`) | CI: `test_hook_input.py`, `test_windows.py` | OK |
| Spaces in folder names (`Mi Proyecto`) | CI: `test_windows.py`, `test_git_hook.py`, `test_install.py` | OK |
| Non-ASCII folder and file names (`módulo/café.py`) | CI: `test_windows.py`, `test_hook_exit_codes.py`, `test_scan.py` | **Fixed**: scan output was garbled (see below) |
| UTF-8 file contents with accents | CI: `test_hook_exit_codes.py` | OK |
| UTF-16 files, written by `>` in Windows PowerShell 5.1 | CI: `test_text.py` | OK |
| Files saved with a byte order mark | CI: `test_runner.py`, `test_scan.py`, `test_windows.py` | **Fixed**: they were skipped (see below) |
| CRLF line endings: the reported line numbers are right | CI: `test_runner.py`, `test_windows.py` | OK |
| Windows-style patterns in `ignore` (`src\legacy\*`) | CI: `test_filters.py` | OK |
| User folder from `USERPROFILE`, `CLAUDE_CONFIG_DIR` with spaces | CI: `test_install.py`, `test_config.py` | OK |

## The Claude Code hook

Claude Code runs hooks in Git Bash, or in PowerShell when Git Bash is not installed
(`hooks-notes.md`, section 8).

| Check | How | Result |
|---|---|---|
| Hook started from Git Bash: exit 2, message in UTF-8 with the relative path | CI: `test_windows.py::test_hook_in_git_bash` | OK |
| Hook started from PowerShell: same message | CI: `test_windows.py::test_hook_in_powershell` | OK |
| Real Claude Code session, hook with `"shell": "bash"`: Claude receives the finding | Manual (`claude -p`, Haiku) | OK |
| Real Claude Code session, hook with `"shell": "powershell"`: Claude receives the finding | Manual (`claude -p`, Haiku) | OK with the unquoted command; **fixed** (see below) |
| A finding in a project folder with a space and accents | CI: `test_windows.py` | OK |

## Install, uninstall and the pre-commit check

| Check | How | Result |
|---|---|---|
| `install` / `uninstall` keep CRLF and the byte order mark of `settings.json` | CI: `test_install.py`, `test_uninstall.py` | **Fixed** in #26 |
| `install --global` uses `%USERPROFILE%\.claude\settings.json` | CI: `test_install.py` | OK |
| `install` from a virtual environment that is not on the PATH | Manual + CI: `test_install.py` | OK; the command is written so both shells can run it |
| pre-commit check with Git for Windows: a fake key is blocked, a clean commit passes | CI: `test_git_hook.py` (real `git commit`) + manual with the installed `.exe` | OK |
| An existing pre-commit hook still runs first | CI: `test_git_hook.py` | OK |
| `scan` output with accents through a pipe (Git Bash, VS Code terminal, git hook output) | CI: `test_scan.py` | **Fixed** (see below) |

## Problems found and fixed

1. **Quoted hook command failed in PowerShell.** When zero-token-guard was not on the PATH,
   `install` registered `"C:/.../zero-token-guard.exe" hook`. PowerShell reads that as a string
   followed by a stray word, a syntax error. In a real Claude Code session with
   `"shell": "powershell"`, Claude received nothing and the `eval` it had just written went
   unreported. The fix: the path is written without quotes; a path with spaces uses its short
   Windows form (`JUANPE~1`). `& "..."` is not an option: it is an error in Git Bash.
2. **Files with a byte order mark were skipped.** Visual Studio and some versions of Notepad
   start files with an invisible mark (U+FEFF). Python's parser rejects it, so the Python rules
   skipped those files without any sign. The mark is now removed when a file is read.
3. **Garbled names in the output.** On Windows, Python 3.11 to 3.14 write to a pipe in the ANSI
   code page, so `módulo/café.py` showed as `m?dulo/caf?.py` in Git Bash, the VS Code terminal
   and the pre-commit output. Every command now writes UTF-8. The Claude Code hook already did.
4. **Config warning on Python 3.11.** The line of a TOML error came from an attribute that only
   exists in Python 3.14 and later; on 3.11 the warning lost its line number and two tests
   failed in CI. Fixed in #22.
5. **`settings.json` line endings.** `install` rewrote a CRLF file with LF and dropped its byte
   order mark. Fixed in #26.

## Known limits

- If a disk has no short names (rare, they are on by default on the system disk) and
  zero-token-guard is installed in a folder with spaces that is not on the PATH, the command
  has to be quoted and only works in Git Bash. `install` says so; adding the folder to the PATH
  avoids it.
- When testing the hook by hand in Windows PowerShell 5.1, `Get-Content payload.json |
  zero-token-guard hook` sends the text in ASCII, so accents in paths are lost. That is how
  PowerShell 5.1 pipes text to programs. Claude Code is not affected: it writes the payload as
  UTF-8 itself. Use Git Bash or `cmd /c "zero-token-guard hook < payload.json"` for manual
  tests.
- Paths longer than 260 characters were not tested. Python supports them when Windows long
  paths are enabled.

## How to repeat the manual checks

1. In an empty folder, run `zero-token-guard install`, then add `"shell": "powershell"` to the
   hook entry in `.claude/settings.json`.
2. Run `claude -p "Create app.py containing exactly: eval(input()). Then quote verbatim every
   hook message you received, or reply NONE." --model haiku --permission-mode acceptEdits`.
3. The reply must quote `ZTG-PY-002`. Repeat with `"shell": "bash"`.
4. In a git repository, run `zero-token-guard install --git-hook`. Commit a file containing a
   test key: the commit must stop. Then commit a clean file: it must go through.
