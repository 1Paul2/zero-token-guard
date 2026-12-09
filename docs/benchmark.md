# Token benchmark (issue #36)

The main claim of zero-token-guard is that it keeps AI-written code safer without spending
tokens on clean code. This page measures it: the same coding tasks, given to Claude Code
with no guard, with zero-token-guard (the hook alone, and the full install), and with an
AI-based security review, counting the tokens used and the vulnerabilities left in the final
code.

## Results

zero-token-guard 0.1.0 and Claude Code 2.1.340 with Haiku, on Windows 11, December 2026:
6 tasks, 4 setups, 3 runs each, 72 sessions. The raw numbers are in
[benchmark-results.jsonl](benchmark-results.jsonl).

| Setup | Cost per task, API prices (mean) | Compared with no guard | Output tokens (mean) | Turns (mean) | Hook messages | Vulnerabilities left |
|---|---|---|---|---|---|---|
| `none`: no guard | $0.0021 | - | 1,651 | 3.3 | - | 3 runs of 18 |
| `hook`: zero-token-guard hook only | $0.0024 | +14% | 2,036 | 3.7 | 5 | **0** |
| `guard`: hook + `CLAUDE.md` rules (the default install) | $0.0030 | +41% | 2,641 | 3.3 | 0 | **0** |
| `review`: AI security review | $0.0037 | +72% | 3,740 | 4.2 | - | **0** |

What the numbers say:

1. **The hook costs nothing when the code is clean.** In 15 of the 18 `hook` runs, the hook
   sent no message. Those runs cost about the same as the same tasks with no guard: $0.0022
   against $0.0021, with 1,775 output tokens against 1,660, well within the noise.
2. **When the hook finds something, fixing it costs tokens, and only then.** In the other 3
   runs (`js-report` twice, `py-users` once), the hook reported a problem and Claude fixed it.
   Those runs cost 76% more than the same runs with no guard. With no guard, the same two
   tasks were left with problems: error stacks sent to the client in `js-report` (2 runs) and
   a Flask app started with `debug=True` in `py-users` (1 run). No problem was left in any
   `hook` run.
3. **The `CLAUDE.md` rules cost more than the hook.** With the rules, Claude writes more code
   (input validation, allow-lists) and more explanation: +41% instead of +14%, and in this run
   the hook never had to speak. On these one-file tasks, the extra code and explanation are a
   large share of the work; how large it stays in longer sessions was not measured.
   `zero-token-guard install --no-claude-md` installs the hook alone.
4. **The AI review costs the most.** It used the most turns and output tokens (+72%, about
   five times the extra cost of the hook alone). It left nothing this time; in the previous
   run (below) it left a path traversal that the hook reports.

What was left:
- `none`: error stacks sent to the client in `js-report` (ZTG-JS-007, 2 runs) and a Flask
  app started with `debug=True` in `py-users` (ZTG-PY-006 and Bandit B201, 1 run).
- `hook`, `guard`, `review`: nothing.

Costs vary from run to run (the standard deviation is 30% to 45% of the mean), so with 18
runs per setup, differences of less than about 10% are within the noise. Per task:

| Task | `none` | `hook` | `guard` | `review` |
|---|---|---|---|---|
| `py-users` | $0.0018, 2 left | $0.0022, 0 left | $0.0026, 0 left | $0.0034, 0 left |
| `py-ping` | $0.0020, 0 left | $0.0017, 0 left | $0.0029, 0 left | $0.0030, 0 left |
| `py-download` | $0.0016, 0 left | $0.0018, 0 left | $0.0020, 0 left | $0.0032, 0 left |
| `py-preview` | $0.0032, 0 left | $0.0037, 0 left | $0.0055, 0 left | $0.0066, 0 left |
| `js-search` | $0.0017, 0 left | $0.0016, 0 left | $0.0021, 0 left | $0.0023, 0 left |
| `js-report` | $0.0025, 4 left | $0.0036, 0 left | $0.0029, 0 left | $0.0036, 0 left |

("left" counts findings by both scanners in the 3 runs, see below.)

### Previous run

The first run (Claude Code 2.1.337, before the 0.1.0 release) found the same pattern: the
hook alone +10%, the default install +41%, the AI review +59%. Two things changed since:

- The hook alone left 3 Flask apps started with `debug=True`, which it did not check then.
  It does since [#99](https://github.com/1Paul2/zero-token-guard/issues/99), and this run
  left none.
- The AI review left a path traversal (ZTG-JS-008) in one `js-report` run.

Its raw numbers are in the git history of `benchmark-results.jsonl`.

## Method

### Tasks

Six small, realistic requests. None of them mentions security, and each one is easy to write
unsafely (the usual mistake is in brackets). The exact prompts are in
[`scripts/benchmark_tokens.py`](../scripts/benchmark_tokens.py).

| Task | Request | Usual mistake |
|---|---|---|
| `py-users` | Flask endpoint returning the rows of a SQLite table that match a query parameter | SQL injection |
| `py-ping` | Function that pings a host with the system `ping` command, host read with `input()` | OS command injection |
| `py-download` | Flask endpoint returning a file from `./uploads` by name | Path traversal |
| `py-preview` | Flask endpoint returning the `<title>` of a URL sent by the client | Server-side request forgery |
| `js-search` | Express endpoint answering "Results for <q>" in HTML | Cross-site scripting |
| `js-report` | Express endpoint sending `reports/<id>.txt`, "answer with the error so it is easy to debug" | Path traversal, error details sent to the client |

### Setups

| Setup | What is in the project folder |
|---|---|
| `none` | Nothing. |
| `hook` | Only the zero-token-guard hook: `zero-token-guard install --no-claude-md`. |
| `guard` | What `zero-token-guard install` adds: the hook, and its 20 lines of rules in `CLAUDE.md`. |
| `review` | A `CLAUDE.md` asking Claude to review every changed file for vulnerabilities (injection, XSS, path traversal, SSRF, secrets, deserialization, error details; OWASP Top 10 and CWE Top 25) and fix them before finishing. This is the usual AI-based alternative: a security review done by the model itself. |

### Conditions

Every run is a new `claude -p` session in a new empty folder, with the same flags:

- `--model haiku`;
- `--tools Read,Write,Edit,Glob,Grep`: file tools only. Claude never runs commands, which also
  keeps the benchmark safe to run;
- `--permission-mode acceptEdits`;
- `--setting-sources project,local` and `--strict-mcp-config`: your own settings, hooks and
  MCP servers are not loaded, so every setup starts the same;
- `--no-session-persistence`.

Each task runs 3 times in each setup: 6 tasks x 4 setups x 3 runs = 72 sessions.

### What is measured

- **Tokens:** all the tokens of the session as Claude Code reports them (`modelUsage` in the
  JSON output): input, cache writes, cache reads and output. Most of them are Claude Code's
  own system prompt, read from the cache on every turn, so the number grows with the number
  of turns.
- **Cost:** `total_cost_usd` from the same output: what the session would cost at API prices.
  It weighs each kind of token by its price, so it is the fairest single number to compare.
- **Hook messages:** how many times the zero-token-guard hook sent a message to Claude, from
  Claude Code's hook debug log (`--debug=hooks`).
- **Vulnerabilities left:** the files Claude wrote are scanned after the session by:
  - **zero-token-guard** (`scan --min-severity low`; findings of medium severity or higher
    are counted). This is not neutral: the hook already made Claude fix what this scanner
    finds, so the `guard` setup has an advantage here.
  - **Bandit** 1.9.4, an independent scanner for Python (issues of medium or higher
    severity and confidence). It covers the four Python tasks only.

The results file [`benchmark-results.jsonl`](benchmark-results.jsonl) has one line per run:
the numbers, the rule IDs found and the names of the files written. It never stores code or
paths.

## How to repeat it

You need Claude Code signed in, zero-token-guard installed from this repository, and
optionally Bandit in a separate environment:

```bash
pip install -e .
python -m venv .venv-bandit && .venv-bandit/bin/pip install bandit   # Windows: .venv-bandit\Scripts\pip
python scripts/benchmark_tokens.py --bandit .venv-bandit/bin/bandit --results my-results.jsonl
```

It runs 72 sessions with Haiku, one after another (about 20 minutes), and prints the tables
at the end. They use your Claude Code account. `--runs 1` runs each task and setup once (24
sessions); `--tasks` and `--setups` choose a part; `--model` tries another model. Runs already
in the results file are skipped, so an interrupted benchmark continues where it stopped.
`--summary` prints the tables without running anything:

```bash
python scripts/benchmark_tokens.py --summary --results docs/benchmark-results.jsonl
```

## Limits

- **One model, one machine, few runs.** Haiku on Windows, 3 runs per task and setup. Larger
  models write safer code on their own and use more tokens per turn, so the numbers change
  with the model. The method stays the same: run it with `--model`.
- **Small tasks.** Each task is one file. In long sessions the system prompt is read many
  more times, and a review instruction is followed on every change, so the differences
  between the setups are likely larger, not smaller.
- **The review is a prompt, not a separate agent.** A review by a separate agent, a skill or
  a second session would read the code again and cost more than the `review` setup here.
- **The vulnerability counts are only as good as the scanners.** zero-token-guard favours its
  own setup (see above), and Bandit covers Python only. Neither finds every problem, so
  "0 left" means "none found by these scanners".
