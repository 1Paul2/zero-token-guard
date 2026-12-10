# Claude Code hooks: research notes

Findings for issue #5. They confirm how Claude Code talks to a `PostToolUse` hook, which the
whole core of zero-token-guard depends on.

- **Sources:** the official reference <https://code.claude.com/docs/en/hooks> and guide
  <https://code.claude.com/docs/en/hooks-guide>, read on 2026-12-05.
- **Experiment:** a real session of Claude Code **2.1.337** on Windows 11, run with a tiny
  logging hook (see [Experiment](#experiment-real-payloads-and-the-feedback-loop)).

Quotes in "quotation marks" are verbatim from the docs. Anything the docs do not say is marked
**not documented**.

## Summary

| Question | Answer | Confirmed by |
|---|---|---|
| Which event? | `PostToolUse`, which "runs immediately after a tool completes successfully" | docs + experiment |
| Where is the edited file? | `tool_input.file_path`, always an absolute path (backslashes on Windows) | docs + experiment |
| Which tools edit files? | `Write` and `Edit`; `NotebookEdit` also exists; `MultiEdit` is **not documented** any more | docs + experiment |
| How to send findings to Claude? | Exit **2** and write the message to **stderr** | docs + experiment |
| What does exit 0 do? | Nothing visible to Claude: "Claude never sees stderr from a hook that exits 0" | docs |
| Can a PostToolUse hook undo the edit? | No: "the tool already ran" | docs |
| Default timeout | 600 seconds for command hooks; configurable per hook in seconds | docs |
| Shell on Windows | Git Bash if installed, otherwise PowerShell | docs |

**Consequences for the design**

1. The flow in section 3 of `PROJECT_BRIEF.md` is correct: clean → exit 0 with no output;
   findings → exit 2 with the compact message on stderr. Claude reads it and fixes the file
   (seen in the experiment).
2. `Write` and `Edit` hooks do **not** fire when a file is changed by a `Bash` command, so the
   hook is also registered for `Bash` and `PowerShell` (#115, section 10). Nothing fires for
   changes made outside Claude Code: the pre-commit check (#28) is the second safety net.
3. The payload already contains the **full file content** (and, for `Edit`, the full previous
   content). The detectors should still read the file from disk once (#8): the payload can be
   large, and the file on disk is what will actually be committed.
4. Because the hook runs in Git Bash *or* PowerShell on Windows, the installer (#23) should
   register a plain command that works in both shells: `zero-token-guard hook`.

## 1. Input: the JSON received on stdin

Docs: <https://code.claude.com/docs/en/hooks#posttooluse-input> and
<https://code.claude.com/docs/en/hooks#common-input-fields>.

Example from the docs:

```json
{
  "session_id": "abc123",
  "transcript_path": "/Users/.../.claude/projects/.../00893aaf-19fa-41d2-8238-13269b9b3ca0.jsonl",
  "cwd": "/Users/...",
  "permission_mode": "default",
  "hook_event_name": "PostToolUse",
  "tool_name": "Write",
  "tool_input": {
    "file_path": "/path/to/file.txt",
    "content": "file content"
  },
  "tool_response": {
    "filePath": "/path/to/file.txt",
    "type": "create"
  },
  "tool_use_id": "toolu_01ABC123...",
  "duration_ms": 12
}
```

Common fields: `session_id` ("Current session identifier"), `transcript_path`, `cwd` ("Current
working directory when the hook is invoked"), `permission_mode`, `hook_event_name`, and in recent
versions `prompt_id`, `scratchpad_dir` and `effort`. `agent_id` / `agent_type` appear when the
hook fires inside a subagent.

About the tool fields: "The input includes both tool_input, the arguments sent to the tool, and
tool_response, the result it returned. The exact schema for both depends on the tool. For a
failed call, tool_response is the error text as a string." Failed calls go to a different event,
`PostToolUseFailure`.

`session_id` is what #12 can use to remember findings already reported in a session.

## 2. File-editing tools

Docs: <https://code.claude.com/docs/en/hooks#pretooluse-input> (the per-tool tables are shared
with `PostToolUse`).

| Tool | `tool_input` fields | Notes |
|---|---|---|
| `Write` | `file_path`, `content` | "Creates or overwrites a file." |
| `Edit` | `file_path`, `old_string`, `new_string`, `replace_all` | "Replaces a string in an existing file." |
| `NotebookEdit` | **not documented** | Named in the docs as a tool that edits files. |
| `MultiEdit` | **not documented** | Not in the docs' list of built-in tools any more. |

- "For the file tools Write, Edit, and Read, tool_input.file_path is always absolute."
- "On Windows, the path arrives with backslash separators", e.g. `"C:\\project\\src\\index.ts"`.

**Recommendation for #6:** read `tool_input.file_path` and, if it is missing, fall back to
`tool_input.notebook_path`. Anything else (unknown tool, no path) → exit 0 silently. Keeping
`MultiEdit` in the matcher costs nothing and covers older Claude Code versions.

## 3. Configuration and matcher

Docs: <https://code.claude.com/docs/en/hooks#matcher-patterns>,
<https://code.claude.com/docs/en/hooks#common-fields>,
<https://code.claude.com/docs/en/hooks#hook-locations>.

Structure used in the experiment (and the one the installer, #23, should write):

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          { "type": "command", "command": "zero-token-guard hook", "timeout": 30 }
        ]
      }
    ]
  }
}
```

Matcher rules:
- `"*"`, `""` or omitted: match every tool.
- "Only letters, digits, `_`, `-`, spaces, `,`, and `|`": "Exact string, or list of exact
  strings separated by `|` or `,`".
- Any other character: "JavaScript regular expression, unanchored" (for example "`Edit.*`
  matches both `Edit` and `NotebookEdit`").
- "Matchers are case-sensitive."

Where hooks can be configured (entries from all levels are merged):

| Location | Scope |
|---|---|
| `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR/settings.json`; on Windows `~` is `%USERPROFILE%`) | All your projects (global install, #24) |
| `.claude/settings.json` | One project, can be committed (project install, #24) |
| `.claude/settings.local.json` | One project, not shared |
| Managed policy settings | Organization-wide |
| Plugin `hooks/hooks.json` | When the plugin is enabled |

Other behavior relevant to the installer:
- "If you define the same handler in more than one settings file, it runs once."
- "When an event fires, its matching hooks run in parallel."
- "Direct edits to hooks in settings files are normally picked up automatically by the file
  watcher." If not, restarting the session forces a reload.
- In interactive sessions, hooks are held back "until you accept the workspace trust dialog for
  the folder".
- `/hooks` inside Claude Code opens "a read-only browser for your configured hooks", useful for
  `doctor` instructions (#25).

## 4. Exit codes

Docs: <https://code.claude.com/docs/en/hooks#exit-code-output> and
<https://code.claude.com/docs/en/hooks#exit-code-2-behavior-per-event>.

| Exit code | General meaning | For `PostToolUse` |
|---|---|---|
| 0 | "Success." JSON fields on stdout are applied | Nothing reaches Claude. "Claude never sees stderr from a hook that exits 0." |
| 2 | "Blocking error." | Cannot block (the tool already ran): "Shows stderr to Claude; the tool already ran" |
| Other | "Non-blocking error. The action proceeds" | Not shown to Claude |

The docs say it directly: "To surface a warning to Claude from a `PostToolUse` or
`PostToolUseFailure` hook, exit 2 instead so Claude sees the stderr even though the tool already
ran."

**Recommendation for #10 and #11:**
- Clean → exit 0, print nothing.
- Findings → exit 2, compact message on stderr.
- Internal error → exit 0 (never 1: it would not reach Claude anyway, and 0 is the documented
  "success" path). At most one short warning, which with exit 0 goes only to debug logs.

## 5. Structured JSON output (alternative to exit 2)

Docs: <https://code.claude.com/docs/en/hooks#json-output> and
<https://code.claude.com/docs/en/hooks#posttooluse-decision-control>.

With exit 0, a hook can print JSON instead:
- `{"decision": "block", "reason": "..."}`: "`\"block\"` adds the `reason` next to the tool
  result. Claude still sees the original output".
- `hookSpecificOutput.additionalContext`: "String added to Claude's context alongside the tool
  result." It "doesn't appear as a chat message in the interface."
- `systemMessage`: "Warning message shown to the user" (not to Claude).
- Limits: `additionalContext` and stdout are capped at 10,000 characters.

The docs do not recommend one channel over the other, and ask to "Choose one approach per hook".
**Decision:** use exit 2 + stderr (simpler, verified in the experiment). JSON output stays an
option if we later want to show a short note to the user too (`systemMessage`).

## 6. Timeout

Docs: <https://code.claude.com/docs/en/hooks#common-fields>.

- `timeout`: "Seconds before canceling." Defaults: "600 for `command`, `http`, and `mcp_tool`".
- After an interrupt, "When the 10 seconds are up, Claude Code kills a command hook that is
  still running, whatever its timeout."

**Recommendation for #11 and #23:** register the hook with `"timeout": 30` and keep our own time
budget at a few seconds, well below both limits.

## 7. Working directory and environment

Docs: <https://code.claude.com/docs/en/hooks#command-hook-fields> and the reference above.

- "Handlers run in the current directory with Claude Code's environment." The `cwd` field in the
  input follows Claude if it changes directory.
- `CLAUDE_PROJECT_DIR`: "the project root where the session started". Use it to find the
  project's `.zero-token-guard.toml` (#22) and to print paths relative to the project (#9).
- "A hook process inherits the parent environment".

## 8. Windows

Docs: <https://code.claude.com/docs/en/hooks#command-hook-fields> and
<https://code.claude.com/docs/en/hooks#failed-hooks-on-windows-without-git-bash>.

- The shell "Defaults to `\"bash\"`, or to `\"powershell\"` on Windows when Git Bash isn't
  installed". `"bash"` "runs the command in Git Bash on Windows".
- In a PowerShell hook, write `"${CLAUDE_PROJECT_DIR}"` or `"$env:CLAUDE_PROJECT_DIR"`; "Don't
  write the bare `$CLAUDE_PROJECT_DIR` spelling in a PowerShell hook."
- The experiment ran on Windows with Git Bash installed: a `python "C:/.../script.py"` command
  worked and paths arrived with backslashes.
- Checked in #30 with real sessions (`docs/windows-checklist.md`): with `"shell": "powershell"`,
  an unquoted command (`C:/venv/Scripts/zero-token-guard.exe hook`) works and exit 2 reaches
  Claude, but a quoted one (`"C:/venv/Scripts/zero-token-guard.exe" hook`) is a PowerShell
  syntax error and nothing reaches Claude. `install` therefore never quotes a path unless it
  has to.

## 9. Security

Docs: <https://code.claude.com/docs/en/hooks#security-considerations>.

"Command hooks execute shell commands with your full user permissions." The docs recommend to
validate inputs, "Always quote shell variables", "Block path traversal", "Use absolute paths" and
"Skip sensitive files". For us this means: treat the stdin JSON as untrusted input, never pass
its values to a shell, and never print file contents beyond the masked finding.

## 10. Shell commands (#115)

Docs: <https://code.claude.com/docs/en/hooks#posttooluse-input>, plus a capture of real
sessions (Claude Code 2.1.339, Windows, `claude -p`, `acceptEdits`).

A hook with the matcher `Bash|PowerShell` gets the command, not the files it changed:

```json
{
  "hook_event_name": "PostToolUse",
  "tool_name": "Bash",
  "tool_input": { "command": "cp template.txt app.py", "description": "Copy the template" },
  "tool_response": {
    "stdout": "",
    "stderr": "",
    "interrupted": false,
    "isImage": false,
    "noOutputExpected": false
  },
  "duration_ms": 412
}
```

- `tool_response.bashEditDiff` (Claude Code 2.1.269 or newer) does list the files, in
  `changedFiles`. It is **off by default**: it needs `bashEditDiffEnabled: true` in the user's
  settings, or a permission mode in which Claude Code records it. The captured sessions did not
  have it. `skipped` means a command such as `git checkout`, and `unavailable` that the list
  could not be made.
- `duration_ms` is in every payload. With it, the dates of the files say which ones were
  written while the command ran.
- A command that fails fires `PostToolUseFailure`, not `PostToolUse`.

**Decision.** `shell_changes.py` uses `bashEditDiff` when it is there. Otherwise it takes the new
and modified files of `git status` (or of a short walk, outside git) whose date is within the
command. Commands that clearly only read (`ls`, `git status`) are skipped before that. The hook
runs after every command, so the detectors are loaded only when there is a file to scan.

**Not seen:** files ignored by git, files committed by the same command, commands that fail or run
in the background, and everything after the 50 most recent files. The last three are covered by
the review at the end (section 12).

## 11. Checking packages before they are installed (#116)

Docs: <https://code.claude.com/docs/en/hooks#common-fields> and
<https://code.claude.com/docs/en/hooks#pretooluse-decision-control>.

`PreToolUse` runs before the command. "A hook that blocks by exiting 2 routes the same way as
`"deny"`: Claude sees the stderr message as the denial reason." Any other exit lets the command
follow the usual permission rules.

The `if` field keeps the hook from starting for other commands. It takes one permission rule,
with no list of rules, so each tool needs its own entry. What we saw in real sessions (Claude Code
2.1.339):

| Command | `Bash(np*)`, `Bash(npm *)` | `Bash(* install *)`, `Bash(npm i *)` |
|---|---|---|
| `cd x && npm i y` | runs | runs |
| `echo $HOME` | no | no |
| `echo $(date)` | no | **runs** |
| `git log \|\| echo $(date)` | **runs** | **runs** |

- A rule with more than the name of a command also runs for every command with `$(...)`, such as
  `git commit -m "$(cat ...)"`. So the rules only have the start of the name, and one rule looks
  anywhere (`*pip*`, for `python -m pip` and `.venv/bin/pip`). `npm test` starts the hook too; it
  ends in about 0.1 seconds.
- Claude Code starts **one process for each rule that matches**, at the same time, even when their
  command is the same. `pip install x && npm install y` would be answered twice, so the first
  process leaves a mark with the `tool_use_id` in the cache folder and the others end.
- `PowerShell(np*)` works in the same way.
- In the result of `claude -p`, a command stopped by a hook is listed in `permission_denials`.
- With the note about `ztg-ignore` in the message, Claude did not use it on its own: it asked the
  user to confirm the package first.

## 12. The review before Claude finishes (#117)

Docs: <https://code.claude.com/docs/en/hooks#stop> and
<https://code.claude.com/docs/en/hooks#subagentstop>. Checked in real sessions (Claude Code
2.1.339, Windows).

- `Stop` runs when Claude is about to finish, and `SubagentStop` when a subagent is. They take no
  matcher. Exit 2 makes it continue, and the model receives `Stop hook feedback:` with our stderr.
- `stop_hook_active` is true when the turn was already continued by a `Stop` hook. Claude Code also
  ends the turn by itself after 8 continuations in a row.
- `transcript_path` starts with the first message and its time. With `--no-session-persistence`
  the file does not exist.
- The payload of `PostToolUse` has `agent_id` when a subagent made the change, and
  `SubagentStop` has the same `agent_id`. Both have the `session_id` of the main session.

**Decision.** `review.py` scans the files the hook saw in the session (kept in the session memory)
and those of `git status` with a date after the session started. Each finding continues a turn at
most once per session, and a turn with `stop_hook_active` always ends. A subagent only answers for
the files it changed: an agent that only reads must not be asked to fix the work of another one.

## Experiment: real payloads and the feedback loop

**Setup.** An empty folder, Claude Code 2.1.337 in non-interactive mode (`claude -p`, model
Haiku, `--permission-mode acceptEdits`) and a `PostToolUse` hook with the matcher
`Write|Edit|MultiEdit|NotebookEdit`. The hook saved every payload it received. When it saw
`app.py` without the line `# reviewed`, it exited 2 with this message on stderr:

```
app.py:1  TEST-RULE (CWE-000)  add the comment '# reviewed' as line 1
```

**Prompt:** create `app.py` with `print('hi')`, then change `hi` to `hello` with the Edit tool.

**What happened.**
1. Claude used `Write` to create `app.py`. The hook received payload 1 and exited 2.
2. Claude received the message and, in its next edit, both changed the text and added the
   requested line. The hook received payload 2 and exited 0.
3. The final file was `# reviewed` + `print('hello')`, and Claude's last reply mentioned it had
   added the line "to satisfy the hook".

This confirms the expected flow: exit 2 + stderr reaches Claude and Claude fixes the problem,
while exit 0 is silent.

**Payload 1, `Write`** (user paths and IDs anonymized):

```json
{
  "session_id": "<session-id>",
  "transcript_path": "C:\\Users\\<user>\\.claude\\projects\\<project>\\<session-id>.jsonl",
  "cwd": "C:\\Users\\<user>\\work",
  "scratchpad_dir": "C:\\Users\\<user>\\AppData\\Local\\Temp\\claude\\<id>\\scratchpad",
  "prompt_id": "<prompt-id>",
  "permission_mode": "acceptEdits",
  "effort": { "level": "medium" },
  "hook_event_name": "PostToolUse",
  "tool_name": "Write",
  "tool_input": {
    "file_path": "C:\\Users\\<user>\\work\\app.py",
    "content": "print('hi')"
  },
  "tool_response": {
    "type": "create",
    "filePath": "C:\\Users\\<user>\\work\\app.py",
    "content": "print('hi')",
    "structuredPatch": [],
    "originalFile": null,
    "userModified": false
  },
  "tool_use_id": "<tool-use-id>",
  "duration_ms": 45
}
```

**Payload 2, `Edit`:**

```json
{
  "session_id": "<session-id>",
  "transcript_path": "C:\\Users\\<user>\\.claude\\projects\\<project>\\<session-id>.jsonl",
  "cwd": "C:\\Users\\<user>\\work",
  "scratchpad_dir": "C:\\Users\\<user>\\AppData\\Local\\Temp\\claude\\<id>\\scratchpad",
  "prompt_id": "<prompt-id>",
  "permission_mode": "acceptEdits",
  "effort": { "level": "medium" },
  "hook_event_name": "PostToolUse",
  "tool_name": "Edit",
  "tool_input": {
    "file_path": "C:\\Users\\<user>\\work\\app.py",
    "old_string": "print('hi')",
    "new_string": "# reviewed\nprint('hello')",
    "replace_all": false
  },
  "tool_response": {
    "filePath": "C:\\Users\\<user>\\work\\app.py",
    "oldString": "print('hi')",
    "newString": "# reviewed\nprint('hello')",
    "originalFile": "print('hi')",
    "structuredPatch": [
      {
        "oldStart": 1,
        "oldLines": 1,
        "newStart": 1,
        "newLines": 2,
        "lines": [
          "-print('hi')",
          "\\ No newline at end of file",
          "+# reviewed",
          "+print('hello')",
          "\\ No newline at end of file"
        ]
      }
    ],
    "userModified": false,
    "replaceAll": false
  },
  "tool_use_id": "<tool-use-id>",
  "duration_ms": 24
}
```

**Not documented, seen in the experiment:**
- `tool_response` for `Write` includes `content`, `structuredPatch`, `originalFile` and
  `userModified`. For `Edit` it includes `originalFile` (the **whole file before the edit**) and a
  `structuredPatch` with line numbers. The payload can therefore be as large as the file, twice.
- `structuredPatch[].newStart` / `newLines` say which lines changed. A future optimization could
  report only findings inside the changed lines, but the whole file must still be scanned:
  an edit can make an existing line dangerous.

## What Claude actually receives (checked in #10)

A second session (Claude Code 2.1.337, Windows) ran the real hook code of #10 with one test
detector. Claude was asked to quote every hook message verbatim. For a file with a finding it
received:

```
PostToolUse:Write hook blocking error from command: ""<command>"": [<command>]: zero-token-guard found 1 problem:
config.py:2  ZTG-TEST-001 Test marker (CWE-000)  delete the DANGER_TEST marker
```

For a clean file it received nothing, and the session finished normally.

**Consequence for the installer (#23):** Claude Code puts the hook's full command **twice** in
front of our message, so every character of the command costs tokens on every report.
Register the shortest possible command, `zero-token-guard hook`, never a long absolute path to
a Python interpreter and script.

## Differences from `PROJECT_BRIEF.md`

- `MultiEdit` is no longer a documented tool. `Write` and `Edit` are the main tools, plus
  `NotebookEdit`.
- The hook runs after shell commands too (#115, section 10), but not when a file is changed
  outside Claude Code (covered by the pre-commit check, #28).
- Otherwise the flow in section 3 is confirmed exactly: exit 0 silent, exit 2 + stderr shown to
  Claude, the tool cannot be undone by the hook.
