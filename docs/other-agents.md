# Other AI coding agents

zero-token-guard was built for Claude Code (see [hooks-notes.md](hooks-notes.md)). Codex and
Gemini CLI have similar hooks: a command runs after the agent edits a file, gets a JSON
description of the edit on stdin, and can send a message back to the model. The same
`zero-token-guard hook` command works for them. A small adapter (`src/zero_token_guard/agents.py`)
finds the edited files in their JSON, and everything else is shared: the detectors, the
short message, the config file and the zero-token clean path.

| Agent | Status | Event and tools | How problems reach the model |
|---|---|---|---|
| Claude Code | Supported, installer | `PostToolUse` after `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | Exit 2, message on stderr |
| OpenAI Codex | Supported, manual setup below | `PostToolUse` after `apply_patch` | Exit 2, message on stderr |
| Gemini CLI | Supported, manual setup below | `AfterTool` after `write_file`, `replace` | Exit 2, message on stderr (replaces the tool result) |
| Cursor | Not supported yet | - | - |

The research was done in December 2026 from each agent's official documentation. The
adapters are tested with payloads built from that documentation, not yet with the agents
themselves. If an agent sends something different, the hook does nothing rather than fail.
Please open an issue with the payload; never include file contents in it.

## OpenAI Codex

Source: the [Codex hooks documentation](https://developers.openai.com/codex/hooks) and the
patch grammar in the Codex repository (`codex-rs/apply-patch/src/parser.rs`).

- **Configuration:**
  - `hooks.json` in `~/.codex/` (every project) or in a project's `.codex/` folder;
  - or a `[hooks]` table in `config.toml` in the same folders.
  - Project hooks load only when the project is trusted.
  - Every new or changed command hook must be reviewed and trusted in `/hooks` before it runs.
- **Event:** `PostToolUse`, with a `matcher` regular expression on the tool name. Files are
  edited by the `apply_patch` tool.
- **Input:** `session_id`, `cwd`, `hook_event_name`, `tool_name`, `tool_input`,
  `tool_response`. For `apply_patch`, `tool_input.command` holds the patch. The edited files
  are on its `*** Add File: <path>`, `*** Update File: <path>` and `*** Move to: <path>`
  lines. Paths are relative to `cwd`. Deleted files (`*** Delete File:`) are not scanned.
- **Output:** exit 2 with the reason on stderr gives the feedback to the model. The edit
  is not undone; Codex continues from the feedback. Exit 0 with nothing printed changes
  nothing.
- **Timeout:** in seconds; the default is 600.

### Setup

Install zero-token-guard (see the README), then create `~/.codex/hooks.json` (or
`.codex/hooks.json` in one project):

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "^apply_patch$",
        "hooks": [
          {
            "type": "command",
            "command": "zero-token-guard hook",
            "timeout": 30,
            "statusMessage": "zero-token-guard: checking the edit"
          }
        ]
      }
    ]
  }
}
```

Then open `/hooks` in Codex and trust the new hook. The config file `.zero-token-guard.toml`
is read from the folder Codex runs the hook in (the session's folder) or your home folder.

## Gemini CLI

Source: the [Gemini CLI hooks reference](https://geminicli.com/docs/hooks/reference/) and the
[tools reference](https://geminicli.com/docs/reference/tools/). The Gemini CLI site says it
was replaced by Antigravity CLI in June 2026. Whether Antigravity CLI keeps the same hooks
has not been checked.

- **Configuration:** a `hooks` object in `settings.json`: `.gemini/settings.json` in the
  project, `~/.gemini/settings.json` for the user. Project hooks are fingerprinted, and
  Gemini warns before running a new or changed one. `/hooks panel` lists them.
- **Event:** `AfterTool`, with a `matcher` regular expression on the tool name. Files are
  edited by `write_file` and `replace`. Both have the path in `tool_input.file_path`.
- **Input:** `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp`,
  `tool_name`, `tool_input`, `tool_response`. The environment also has `GEMINI_PROJECT_DIR`
  and, for compatibility, `CLAUDE_PROJECT_DIR`.
- **Output:** exit 2 hides the tool result and sends stderr to the model in its place; the
  turn continues. Exit 0 with nothing on stdout changes nothing. (Gemini CLI reads stdout
  as JSON, so the hook never writes to stdout.)
- **Timeout:** in milliseconds; the default is 60000.

### Setup

Install zero-token-guard, then add this to `.gemini/settings.json` (project) or
`~/.gemini/settings.json` (every project):

```json
{
  "hooks": {
    "AfterTool": [
      {
        "matcher": "^(write_file|replace)$",
        "hooks": [
          {
            "name": "zero-token-guard",
            "type": "command",
            "command": "zero-token-guard hook",
            "timeout": 30000
          }
        ]
      }
    ]
  }
}
```

## Cursor

Cursor documents hooks in a `hooks.json` file (`.cursor/hooks.json` in the project, or
`~/.cursor/hooks.json`). The documentation describes an `afterFileEdit` event with the path
of the edited file. In December 2026, every Cursor hooks documentation page redirected to
another domain. The current input format and whether `afterFileEdit` can send a message
back to the model could not be confirmed from Cursor's own documentation. Forum reports
also describe edits that do not trigger the hook. Support is left for a later issue, once
the format can be checked against the official documentation or a real session.

## Adding another agent

1. Document its hook mechanism here: where the config lives, the event after a file edit,
   the JSON it sends, and how a message reaches the model.
2. Teach `adapted_paths` in `src/zero_token_guard/agents.py` to find the edited files in
   that JSON. Keep everything else shared.
3. Add tests with payloads built from the documentation (`tests/test_agents.py`). Every test
   must run offline and never use the real agent.
