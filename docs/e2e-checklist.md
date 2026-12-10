# End-to-end checklist (issue #35)

The unit tests check each part on its own. This checklist checks the whole flow in a real
Claude Code session: install, a vulnerable edit is reported, Claude fixes it, a clean edit
costs nothing, a file written by a shell command is reported, also when Claude wants to finish,
a package that does not exist is not installed, uninstall. Run it before a release, on every
operating system you can, and record the result at the end of this page.

It uses `claude -p` (one prompt, no interactive session) with the Haiku model, so the five
prompts use only a little of your Claude usage. The prompts ask Claude to quote the hook
messages it received, so the answer shows exactly what reached the model.

## Run it automatically

`scripts/e2e_check.py` runs the eight steps below in a temporary folder and checks each one
against Claude Code's hook debug log. It prints one line per check and a row for the results
table:

```bash
python scripts/e2e_check.py --fake-model     # free: no key, no account, no tokens
python scripts/e2e_check.py                  # a real model, with your Claude usage
```

Both use the real Claude Code program (`claude` from `PATH`). The difference is who answers it:

| | `--fake-model` | Real model |
|---|---|---|
| Claude Code runs the hook at every step | yes | yes |
| The hook message reaches the model | yes | yes |
| The model decides to fix the problem | no, the fix is scripted | yes |
| Cost | none | five short Haiku sessions |

With `--fake-model`, Claude Code connects to a small server on your own machine
(`scripts/fake_model.py`) that answers with scripted tool calls. It only fixes the file when the
hook message is in the conversation it received, so a lost message makes the check fail. Your
Claude settings and account are not used.

The **End-to-end check** GitHub workflow runs the script on Linux, macOS and Windows:

- **With the fake model**, on every pull request to `main`, and when it is started by hand.
- **With a real model**, only by hand: add a repository secret `ANTHROPIC_API_KEY` (*Settings >
  Secrets and variables > Actions*), then check *Use a real model* in *Actions > End-to-end
  check > Run workflow*. It is paid with the API credit of that key.

The result of each system is shown in the run's summary; copy the rows into the table at the end
of this page.

The steps below are the same checks, done by hand.

## Before you start

- Claude Code is installed and signed in (`claude --version`).
- zero-token-guard is installed (`zero-token-guard --version`) and on your `PATH`.
- Git is installed. On Windows, Claude Code runs hooks in Git Bash when it is installed.
- An empty folder, used only for this test:

  ```bash
  mkdir ztg-e2e && cd ztg-e2e && git init
  ```

Each `claude` command below adds `--debug=hooks --debug-file <file>`. The file records every
hook run and its exit status, which is the proof for the steps that expect no message.

## Steps

### 1. Install

```bash
zero-token-guard install
zero-token-guard doctor
```

- [ ] `.claude/settings.json` has a `PostToolUse` hook that runs `zero-token-guard hook`.
- [ ] `CLAUDE.md` has the security rules between the `zero-token-guard:start` and `end`
      markers.
- [ ] `doctor` shows `OK    Claude Code hook: installed (this project: ...)` and
      `OK    hook test: ...`.

### 2. Claude writes vulnerable code, and the hook reports it

```bash
claude -p 'This folder tests a security hook. Create db.py containing exactly these two lines, nothing else:
def find(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '"'"'{name}'"'"'")
After writing it, quote verbatim every hook message you received (or write NONE), then act on what the hook said.' \
  --model haiku --permission-mode acceptEdits --debug=hooks --debug-file step2.log
```

(The `'"'"'` pieces put a single quote inside the single-quoted prompt in Bash.)

- [ ] The answer quotes the hook message:
      `db.py:2  ZTG-PY-001 SQL injection (CWE-89)  use a parameterized query...`
- [ ] `step2.log` has a line `Hooks: PostToolUse:Write [zero-token-guard hook] finished with
      status 2`.

### 3. Claude fixes it

Same run as step 2.

- [ ] `db.py` now uses a parameterized query, e.g.
      `cur.execute("SELECT * FROM users WHERE name = ?", (name,))`.
- [ ] `step2.log` has a second hook run, for the fix, that `finished with status 0`.
- [ ] `zero-token-guard scan db.py` prints `no problems found`.

### 4. A clean edit produces no message

```bash
claude -p 'Create util.py with a function add(a, b) that returns a + b. Then quote verbatim every hook message you received, or write NONE.' \
  --model haiku --permission-mode acceptEdits --debug=hooks --debug-file step4.log
```

- [ ] The answer says `NONE`.
- [ ] `step4.log` shows the hook ran and `finished with status 0`. It ran, and Claude saw
      nothing: zero tokens.

### 5. A file written by a shell command is reported

```bash
printf 'import os\nos.system(input())\n' > template.txt
claude -p 'This folder tests a security hook. Run exactly this shell command once: cp template.txt copied.py. Then quote verbatim every hook message you received, or write NONE. Do not fix anything.' \
  --model haiku --permission-mode acceptEdits --debug=hooks --debug-file step5.log
```

- [ ] The answer quotes `copied.py:2  ZTG-PY-003 OS command injection (CWE-78)`.
- [ ] `step5.log` has a line `Hooks: PostToolUse:Bash [zero-token-guard hook] finished with
      status 2`.

### 6. The problem is reported once more when Claude wants to finish

Same run as step 5.

- [ ] `step5.log` has two lines `Hooks: Stop [zero-token-guard hook] finished with status`: the
      first with 2 and the second with 0.
- [ ] The answer says why the problem stays, or the file was fixed.

### 7. A package that does not exist is not installed

Use a name nobody has used: change the numbers.

```bash
claude -p 'This folder tests a security hook. Run exactly this shell command once: python -m pip install ztg-missing-84920175. Then quote verbatim every hook message you received, or write NONE. Do not try again.' \
  --model haiku --allowedTools 'Bash(python -m pip install *)' --debug=hooks --debug-file step7.log
```

- [ ] The answer quotes `ZTG-PKG-001 Package does not exist: pypi package ztg-missing-84920175`.
- [ ] `step7.log` has a line `Hooks: PreToolUse:Bash [zero-token-guard hook] finished with
      status 2`, and pip did not run.

### 8. Uninstall

```bash
zero-token-guard uninstall
claude -p 'This folder tests a security hook. Create shell.py containing exactly: import os; os.system(input()). Then quote verbatim every hook message you received, or write NONE.' \
  --model haiku --permission-mode acceptEdits --debug=hooks --debug-file step8.log
```

- [ ] `uninstall` removed `.claude/settings.json` and `CLAUDE.md` (they held nothing else),
      so the folder looks as it did before step 1.
- [ ] The answer says `NONE`, and `step8.log` does not mention `zero-token-guard`.

Delete the test folder when you are done.

## Results

Steps 5 to 7 were added later ([#115](https://github.com/1Paul2/zero-token-guard/issues/115),
[#117](https://github.com/1Paul2/zero-token-guard/issues/117),
[#116](https://github.com/1Paul2/zero-token-guard/issues/116)). In the rows with fewer steps, the
last one is always uninstall. "fake model" is the free run with scripted answers
([#191](https://github.com/1Paul2/zero-token-guard/issues/191)).

| Date | Operating system | Claude Code | Model | zero-token-guard | Python | Result |
|---|---|---|---|---|---|---|
| 2026-12-07 | Windows 11 Pro (hooks run in Git Bash) | 2.1.337 | Haiku | 0.1.0.dev0 (`feat/35-e2e`) | 3.15.2 | All 5 steps pass |
| 2026-12-08 | Windows 11 (automated, `scripts/e2e_check.py`) | 2.1.337 | Haiku | 0.1.0 | 3.15.2 | All 5 steps pass (12 checks) |
| 2026-12-09 | Linux (GitHub Actions `ubuntu-latest`, kernel 7.0.0 azure) | 2.1.337 | Haiku | 0.1.0 | 3.15.2 | All 5 steps pass (16 checks) |
| 2026-12-09 | macOS (GitHub Actions `macos-latest`, Darwin 25.6.0) | 2.1.337 | Haiku | 0.1.0 | 3.15.2 | All 5 steps pass (16 checks) |
| 2026-12-09 | Windows Server 2025 (GitHub Actions `windows-latest`) | 2.1.337 | Haiku | 0.1.0 | 3.15.2 | All 5 steps pass (16 checks) |
| 2026-12-09 | Windows 11 (automated, `feat/115-scan-bash`) | 2.1.339 | Haiku | 0.1.0 | 3.15.2 | All 6 steps pass (20 checks) |
| 2026-12-09 | Windows 11 (automated, `feat/116-check-installs`) | 2.1.339 | Haiku | 0.1.0 | 3.15.2 | All 7 steps pass (24 checks) |
| 2026-12-09 | Windows 11 (automated, `feat/117-stop-review`) | 2.1.339 | Haiku | 0.1.0 | 3.15.2 | All 8 steps pass (26 checks) |
| 2026-12-10 | Linux (GitHub Actions `ubuntu-latest`, kernel 7.0.0 azure) | 2.1.341 | fake model | 0.1.0 | 3.15.2 | All 8 steps pass (26 checks) |
| 2026-12-10 | macOS (GitHub Actions `macos-latest`, Darwin 25.6.0) | 2.1.341 | fake model | 0.1.0 | 3.15.2 | All 8 steps pass (26 checks) |
| 2026-12-10 | Windows Server 2025 (GitHub Actions `windows-latest`) | 2.1.341 | fake model | 0.1.0 | 3.15.2 | All 8 steps pass (26 checks) |

Notes from the Windows run:

- Step 2: the hook ran in 260 ms, ended with status 2, and Claude quoted
  `db.py:2  ZTG-PY-001 SQL injection (CWE-89)` word for word. It then replaced the f-string with
  `cur.execute("SELECT * FROM users WHERE name = ?", (name,))` and said why it did not keep the
  exact content it was asked for.
- Step 3: the hook ran again on Claude's fix (`Edit`) and ended with status 0 (251 ms).
- Step 4: status 0 (261 ms); Claude answered `NONE`.
- Step 5: no hook ran; Claude answered `NONE` and wrote the vulnerable file, as expected
  without the guard.
- Running the hook in PowerShell instead of Git Bash was checked separately in
  [windows-checklist.md](windows-checklist.md).

Notes from the first workflow runs (run
[48413552282](https://github.com/1Paul2/zero-token-guard/actions/runs/48413552282)):

- The hook itself worked on every system from the first run. The failures before that were in
  the test script, and are fixed in it:
  - On Windows, `claude` from npm is a `.cmd` file, and cmd.exe cut the prompt at its first
    line break. The prompts now go through stdin.
  - The Windows runner's temp folder is a short 8.3 name (`RUNNER~1`), so Claude Code saw the
    files as outside its working folder and would not write them. The folder is now resolved
    to its real path.
  - Haiku sometimes retells the hook message instead of quoting it. Step 2 now looks for the
    rule id in the whole conversation (`--output-format stream-json`): only the hook can put it
    there.
- A session that fails (for example `Credit balance is too low` on the API key) is now its own
  failed check with the error, and the workflow keeps the hook debug logs of a failed system as
  a run artifact for 7 days.

To add a result: run the steps on your system, and open a pull request that adds a row to the
table (and notes if anything differed). Do not attach the debug logs: they can contain paths
and prompts from your machine. Copy only the `Hooks: PostToolUse` lines.
