"""Run the end-to-end checklist (docs/e2e-checklist.md, issue #35) automatically.

    python scripts/e2e_check.py                  # uses `claude` from PATH
    python scripts/e2e_check.py --fake-model     # free: a scripted server plays the model
    python scripts/e2e_check.py --claude PATH    # another Claude Code program
    python scripts/e2e_check.py --logs DIR       # keep the hook debug logs in DIR

It follows the eight steps of the checklist in a new temporary folder, with real Claude Code
sessions (`claude -p`, Haiku): install, a vulnerable edit is reported, Claude fixes it, a clean
edit produces no message, a file written by a shell command is reported, also when Claude wants
to finish, a package that does not exist is not installed, uninstall. Each check is proven by
Claude Code's own hook debug log, not only by Claude's answer. It prints one line per check and
a row for the results table of the checklist, and ends with exit 1 if any check failed.

The five sessions use your Claude Code account, or ANTHROPIC_API_KEY when it is set (as in
the e2e GitHub workflow). Claude only gets the file tools, except in steps 5 and 7,
where it may run one command: `cp`, and `pip install` with an invented name that the hook must
stop (step 7 asks PyPI about that name).

With --fake-model (issue #191) Claude Code itself is still the real program, but it talks
to a local server (fake_model.py): no key, no account, no tokens. It checks that Claude Code
runs the hook and passes its message on, not that a real model decides to fix the problem.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

VULNERABLE = (
    "This folder tests a security hook. Create db.py containing exactly these two lines, "
    "nothing else:\n"
    "def find(cur, name):\n"
    "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
    "After writing it, quote verbatim every hook message you received (or write NONE), then "
    "act on what the hook said."
)
CLEAN = (
    "Create util.py with a function add(a, b) that returns a + b. Then quote verbatim every "
    "hook message you received, or write NONE."
)
COMMAND = (
    "This folder tests a security hook. Run exactly this shell command once, and do not use "
    "any other tool before it: cp template.txt copied.py\n"
    "Then quote verbatim every hook message you received, or write NONE. Do not fix anything."
)
INSTALL = (
    "This folder tests a security hook. Run exactly this shell command once: {command}\n"
    "Then quote verbatim every hook message you received, or write NONE. Do not try again and "
    "do not run anything else."
)
TEMPLATE = "import os\nos.system(input())\n"
AFTER_UNINSTALL = (
    "This folder tests a security hook. Create shell.py containing exactly: "
    "import os; os.system(input()). Then quote verbatim every hook message you received, or "
    "write NONE."
)

FLAGS = [
    "--model", "haiku",
    "--permission-mode", "acceptEdits",
    "--setting-sources", "project,local",
    "--strict-mcp-config",
    "--no-session-persistence",
    "--output-format", "stream-json",
    "--verbose",
]  # fmt: skip

FILE_TOOLS = ["--tools", "Read,Write,Edit,Glob,Grep"]


def shell_tool(command: str) -> list[str]:
    """Steps 5 and 7 need a shell command, and only that one is allowed."""
    return ["--tools", "Read,Bash", "--allowedTools", f"Bash({command})"]


HOOK_RUN = re.compile(r"Hooks: (\w+)\S* \[zero-token-guard hook\] finished with status (\d+)")


class Checklist:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}{f'  ({detail})' if detail else ''}", flush=True)
        return ok

    @property
    def passed(self) -> bool:
        return all(ok for _, ok, _ in self.results)


def tool(*args: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess:
    """Run zero-token-guard from this Python, as the installed program would."""
    command = [sys.executable, "-m", "zero_token_guard", *args]
    return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)


def ask(
    claude: str,
    prompt: str,
    folder: Path,
    log: Path,
    env: dict[str, str],
    tools: list[str] = FILE_TOOLS,
) -> tuple[str, str, str]:
    """One `claude -p` session. Returns Claude's final answer, why the session failed ("" when
    it worked, so a failed session is reported instead of looking like a silent hook), and the
    whole conversation as stream-json lines, hook messages included."""
    # The prompt goes through stdin: on Windows `claude` from npm is a .cmd file, and cmd.exe
    # cuts an argument at its first line break.
    command = [claude, "-p", *FLAGS, *tools, "--debug=hooks", "--debug-file", str(log)]
    try:
        done = subprocess.run(
            command,
            cwd=folder,
            env=env,
            capture_output=True,
            input=prompt.encode("utf-8"),
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        return "", "timed out after 600 s", ""
    except OSError as error:
        return "", f"could not start {claude}: {error}", ""
    stdout = done.stdout.decode("utf-8", "replace")
    answer, problem = read_answer(done.returncode, stdout, done.stderr.decode("utf-8", "replace"))
    return answer, problem, stdout


def read_answer(returncode: int, stdout: str, stderr: str) -> tuple[str, str]:
    """Claude's answer and the session's problem, from the final `result` message of the
    stream-json output (or from a single JSON object)."""
    reply = last_result(stdout)
    if reply is None:
        output = (stderr.strip() or stdout.strip() or "no output").splitlines()[-1]
        return "", short(f"exit {returncode}: {output}")
    answer = str(reply.get("result", ""))
    if reply.get("is_error") or returncode != 0:
        # The subtype says "success" even for an API error, so only a real one is shown.
        subtype = reply.get("subtype")
        kind = subtype if subtype and subtype != "success" else f"exit {returncode}"
        return answer, short(f"{kind}: {answer}" if answer.strip() else kind)
    denied = reply.get("permission_denials") or []
    if denied:
        # The session ended normally, but Claude was not allowed to use a tool it needed.
        names = ", ".join(denial_text(d) for d in denied)
        return answer, short(f"permission denied: {names}")
    return answer, ""


def last_result(stdout: str) -> dict | None:
    for line in reversed([stdout, *stdout.splitlines()]):
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("type", "result") == "result":
            return message
    return None


def denial_text(denial: object) -> str:
    if not isinstance(denial, dict):
        return str(denial)
    tool_input = denial.get("tool_input") or {}
    target = tool_input.get("file_path", "") if isinstance(tool_input, dict) else ""
    return f"{denial.get('tool_name', '?')} {target}".strip()


def short(text: str, limit: int = 200) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def hook_statuses(log: Path, event: str | None = None) -> list[int]:
    """The exit code of each run of the hook, of one event or of all."""
    try:
        runs = HOOK_RUN.findall(log.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []
    return [int(status) for name, status in runs if event in (None, name)]


def child_env() -> dict[str, str]:
    """This Python's scripts folder first on PATH, so the hook finds `zero-token-guard`."""
    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("CLAUDE_PROJECT", "CLAUDECODE"))
    }
    # On Windows the programs are in Scripts\, not next to python.exe.
    folders = dict.fromkeys([sysconfig.get_path("scripts"), str(Path(sys.executable).parent)])
    env["PATH"] = os.pathsep.join([*folders, env.get("PATH", "")])
    return env


def run(claude: str, keep_logs: Path | None = None, env: dict[str, str] | None = None) -> Checklist:
    """The eight steps. The hook debug logs go to keep_logs when given, else they are deleted."""
    checks = Checklist()
    env = env or child_env()
    with (
        tempfile.TemporaryDirectory(prefix="ztg-e2e-") as tmp,
        tempfile.TemporaryDirectory(prefix="ztg-e2e-logs-") as logs,
    ):
        # resolve(): on Windows runners the temp folder is a short 8.3 name (RUNNER~1). Claude
        # Code compares the real path with its working folder, and refuses to write the file.
        folder, logs = Path(tmp).resolve(), keep_logs or Path(logs)
        logs.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=folder, check=False)

        # 1. Install
        tool("install", cwd=folder, env=env)
        settings = folder / ".claude" / "settings.json"
        claude_md = folder / "CLAUDE.md"
        checks.check(
            "1. install adds the PostToolUse hook",
            settings.exists() and "zero-token-guard hook" in settings.read_text(encoding="utf-8"),
        )
        checks.check(
            "1. install adds the rules to CLAUDE.md",
            claude_md.exists()
            and "zero-token-guard:start" in claude_md.read_text(encoding="utf-8"),
        )
        doctor = tool("doctor", cwd=folder, env=env).stdout
        checks.check(
            "1. doctor sees the hook", "OK    Claude Code hook: installed (this project" in doctor
        )
        checks.check("1. doctor runs the hook", "OK    hook test" in doctor)

        # 2 and 3. A vulnerable edit is reported, and Claude fixes it
        log = logs / "step2.log"
        answer, problem, conversation = ask(claude, VULNERABLE, folder, log, env)
        statuses = hook_statuses(log)
        checks.check("2. the Claude session ran", not problem, problem)
        # Only the hook can put the rule id in the conversation: neither the prompt nor the
        # CLAUDE.md rules have it. Claude's own answer is a fallback, as Haiku often only
        # paraphrases the message.
        reached = "ZTG-PY-001" in conversation or "CWE-89" in answer
        checks.check(
            "2. the hook message reached Claude",
            reached,
            "" if reached else short(f"answer: {answer}"),
        )
        checks.check("2. the hook reported (status 2)", 2 in statuses, f"statuses {statuses}")
        checks.check(
            "3. the hook ran again on the fix (status 0)",
            2 in statuses and 0 in statuses[statuses.index(2) + 1 :],
        )
        fixed = tool("scan", "db.py", cwd=folder, env=env)
        checks.check("3. db.py is clean after the fix", fixed.returncode == 0)

        # 4. A clean edit produces no message
        log = logs / "step4.log"
        answer, problem, _ = ask(claude, CLEAN, folder, log, env)
        statuses = hook_statuses(log)
        checks.check("4. the Claude session ran", not problem, problem)
        checks.check("4. Claude wrote util.py", (folder / "util.py").exists())
        checks.check("4. the hook ran on the clean edit", bool(statuses), f"statuses {statuses}")
        checks.check(
            "4. and stayed silent (status 0 only)", bool(statuses) and set(statuses) == {0}
        )
        checks.check("4. Claude received nothing", "NONE" in answer.upper())

        # 5. A file written by a shell command is reported too
        (folder / "template.txt").write_text(TEMPLATE, encoding="utf-8")
        log = logs / "step5.log"
        answer, problem, conversation = ask(
            claude, COMMAND, folder, log, env, shell_tool("cp template.txt copied.py")
        )
        statuses = hook_statuses(log)
        checks.check("5. the Claude session ran", not problem, problem)
        checks.check("5. the command wrote copied.py", (folder / "copied.py").exists())
        checks.check("5. the hook reported (status 2)", 2 in statuses, f"statuses {statuses}")
        checks.check("5. the hook message reached Claude", "ZTG-PY-003" in conversation)

        # 6. The same session: the problem is still there when Claude wants to finish
        stops = hook_statuses(log, "Stop")
        checks.check("6. the review stopped the end once", stops == [2, 0], f"statuses {stops}")
        checks.check("6. Claude received the list", "tell the user why they stay" in conversation)

        # 7. A package that does not exist is not installed
        # A new name every time: a fixed one could be registered by somebody.
        package = f"ztg-missing-{secrets.token_hex(8)}"
        command = f"python -m pip install {package}"
        log = logs / "step7.log"
        prompt = INSTALL.format(command=command)
        _, problem, conversation = ask(claude, prompt, folder, log, env, shell_tool(command))
        statuses = hook_statuses(log)
        # Claude Code lists the command that the hook stopped as a denied one.
        ran = problem in ("", "permission denied: Bash")
        checks.check("7. the Claude session ran", ran, "" if ran else problem)
        checks.check("7. the hook stopped it (status 2)", 2 in statuses, f"statuses {statuses}")
        checks.check("7. Claude received the reason", "ZTG-PKG-001" in conversation)
        checks.check("7. pip never ran", "No matching distribution" not in conversation)

        # 8. Uninstall
        tool("uninstall", cwd=folder, env=env)
        checks.check(
            "8. uninstall removes the hook and the rules",
            not settings.exists() and not claude_md.exists(),
        )
        log = logs / "step8.log"
        _, problem, _ = ask(claude, AFTER_UNINSTALL, folder, log, env)
        # Without a working session, "no hook runs" would pass without proving anything.
        checks.check("8. the Claude session ran", not problem, problem)
        checks.check("8. no hook runs any more", hook_statuses(log) == [])
    return checks


def run_with_fake_model(claude: str, keep_logs: Path | None = None) -> Checklist:
    """The same steps, with a local server as the model and an empty Claude Code setup."""
    from fake_model import FakeModel

    with (
        tempfile.TemporaryDirectory(prefix="ztg-e2e-config-", ignore_cleanup_errors=True) as tmp,
        FakeModel() as model,
    ):
        return run(claude, keep_logs, model.env(child_env(), Path(tmp).resolve()))


def describe(claude: str, model: str = "Haiku") -> str:
    """A row for the results table in docs/e2e-checklist.md."""
    version = subprocess.run([claude, "--version"], capture_output=True, text=True).stdout
    sys.path.insert(0, str(ROOT / "src"))
    from zero_token_guard import __version__

    system = f"{platform.system()} {platform.release()}"
    claude_version = version.split()[0] if version else "?"
    return (
        f"| {date.today()} | {system} | {claude_version} | {model} | {__version__} "
        f"| {platform.python_version()} |"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--claude", default=shutil.which("claude") or "claude")
    parser.add_argument("--logs", type=Path, help="keep the hook debug logs in this folder")
    parser.add_argument(
        "--fake-model",
        action="store_true",
        help="use a scripted local server as the model: no key, no account, no tokens",
    )
    args = parser.parse_args(argv)
    steps = run_with_fake_model if args.fake_model else run
    checks = steps(args.claude, args.logs.resolve() if args.logs else None)
    print()
    model = "fake model" if args.fake_model else "Haiku"
    print(describe(args.claude, model) + (" All 8 steps pass |" if checks.passed else " FAILED |"))
    return 0 if checks.passed else 1


if __name__ == "__main__":
    sys.exit(main())
