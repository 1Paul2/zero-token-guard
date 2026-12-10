"""How long the hook takes after one edit or command (issue #37). Results: docs/performance.md.

    python scripts/benchmark_hook.py             # files, commands, dependency files offline/cached
    python scripts/benchmark_hook.py --network   # also dependency files with an empty cache
    python scripts/benchmark_hook.py --runs 9    # more runs per case (the median is shown)

Each case runs the hook as Claude Code does: a new `zero-token-guard hook` process that gets
the PostToolUse JSON on stdin. The time includes starting Python, so it is what the user
waits for. The files are clean (no findings), which is the usual case.

`--network` sends the names and versions of the packages below (all public) to PyPI, npm
and OSV, exactly as the packages and vulnerabilities detectors do. Nothing else is sent.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from zero_token_guard.detectors.packages.osv import VulnerabilityCache  # noqa: E402
from zero_token_guard.detectors.packages.registry import PackageCache, PackageInfo  # noqa: E402
from zero_token_guard.session import CACHE_DIR_ENV  # noqa: E402

SIZES = {"small": 50, "medium": 1_000, "large": 10_000}
#: Files in the repository of the cases with shell commands.
SHELL_FILES = 500

#: Real, established packages that are not in the "popular" list, so every one is looked up.
PYPI_PACKAGES = {
    "arrow": "1.3.0", "pendulum": "3.0.0", "marshmallow": "3.21.3", "structlog": "24.4.0",
    "loguru": "0.7.2", "tenacity": "9.0.0", "orjson": "3.10.7", "cachetools": "5.5.0",
    "boltons": "24.0.0", "toolz": "0.12.1", "more-itertools": "10.5.0", "humanize": "4.10.0",
    "tabulate": "0.9.0", "python-slugify": "8.0.4", "bleach": "6.1.0", "passlib": "1.7.4",
    "itsdangerous": "2.2.0", "blinker": "1.8.2", "mako": "1.3.5", "watchdog": "5.0.2",
    "schedule": "1.2.2", "apscheduler": "3.10.4", "prometheus-client": "0.20.0",
    "pydantic-settings": "2.5.2", "email-validator": "2.2.0", "babel": "2.16.0",
    "simplejson": "3.19.3", "regex": "2024.9.11", "msgpack": "1.1.0", "pyotp": "2.9.0",
}  # fmt: skip
NPM_PACKAGES = {
    "nanoid": "5.0.7", "ms": "2.1.3", "qs": "6.13.0", "mime": "4.0.4", "cookie": "0.6.0",
    "escape-html": "1.0.3", "on-finished": "2.4.1", "fresh": "0.5.2", "etag": "1.8.1",
    "vary": "1.1.2", "bytes": "3.1.2", "depd": "2.0.0", "statuses": "2.0.1",
    "encodeurl": "2.0.0", "raw-body": "3.0.0", "content-type": "1.0.5", "accepts": "1.3.8",
    "type-is": "1.6.18", "mime-types": "2.1.35", "negotiator": "0.6.3",
}  # fmt: skip


# --- clean sample files ---------------------------------------------------------------------


def python_source(lines: int) -> str:
    """Ordinary Python: functions with loops, dicts, f-strings, a parameterized query and
    logging, repeated up to `lines` lines. Nothing in it is a finding."""
    block = [
        "def total_{n}(orders, tax_rate=0.13):",
        '    """Sum the orders of one customer."""',
        "    subtotal = 0",
        "    for order in orders:",
        "        if order.get('status') == 'paid':",
        "            subtotal += order['amount'] * order.get('quantity', 1)",
        "    summary = {'subtotal': subtotal, 'tax': round(subtotal * tax_rate, 2)}",
        "    logger.info('customer %s has %d orders', orders[0]['customer'], len(orders))",
        "    cursor.execute('SELECT name FROM customers WHERE id = %s', (orders[0]['id'],))",
        "    return summary | {'label': f\"total {summary['subtotal']:.2f}\"}",
        "",
        "",
    ]
    out = ["import logging", "", "logger = logging.getLogger(__name__)", "", ""]
    n = 0
    while len(out) < lines:
        out += [line.replace("{n}", str(n)) for line in block]
        n += 1
    return "\n".join(out[:lines]) + "\n"


def js_source(lines: int) -> str:
    """Ordinary JavaScript with the same shape as `python_source`."""
    block = [
        "function total{n}(orders, taxRate = 0.13) {{",
        "  // Sum the orders of one customer.",
        "  let subtotal = 0;",
        "  for (const order of orders) {{",
        "    if (order.status === 'paid') subtotal += order.amount * (order.quantity ?? 1);",
        "  }}",
        "  const summary = {{ subtotal, tax: Math.round(subtotal * taxRate * 100) / 100 }};",
        "  console.log(`customer ${{orders[0].customer}} has ${{orders.length}} orders`);",
        "  db.query('SELECT name FROM customers WHERE id = $1', [orders[0].id]);",
        "  return {{ ...summary, label: `total ${{summary.subtotal.toFixed(2)}}` }};",
        "}}",
        "",
    ]
    out = ["'use strict';", ""]
    n = 0
    while len(out) < lines:
        out += [line.format(n=n) for line in block]
        n += 1
    return "\n".join(out[:lines]) + "\n"


def requirements() -> str:
    return "".join(f"{name}=={version}\n" for name, version in PYPI_PACKAGES.items())


def package_json() -> str:
    return json.dumps({"name": "shop", "dependencies": NPM_PACKAGES}, indent=2) + "\n"


# --- running the hook -----------------------------------------------------------------------


def run_hook(
    path: Path | None,
    env: dict[str, str],
    command: str = "",
    cwd: Path | None = None,
    event: str = "PostToolUse",
) -> tuple[float, int]:
    """One run after an edit of `path`, or around a shell command in the folder `cwd`."""
    payload = {
        "hook_event_name": event,
        "session_id": f"benchmark-{time.time_ns()}",
        "tool_name": "Bash" if command else "Write",
        "tool_input": {"command": command} if command else {"file_path": str(path)},
        "duration_ms": 10,
    }
    if event == "Stop":
        payload |= {"stop_hook_active": False, "transcript_path": str(path)}
    if cwd is not None:
        payload["cwd"] = str(cwd)
    start = time.perf_counter()
    done = subprocess.run(
        [sys.executable, "-m", "zero_token_guard", "hook"],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env=env,
        timeout=60,
    )
    return time.perf_counter() - start, done.returncode


def shell_repository(folder: Path) -> None:
    """A git repository of ordinary size, for the cases with shell commands."""
    for number in range(SHELL_FILES):
        path = folder / f"pkg{number % 20}" / f"module{number}.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(python_source(20), encoding="utf-8")
    for command in (
        ["init", "-q"],
        ["add", "."],
        ["-c", "user.name=b", "-c", "user.email=b@example.com", "commit", "-qm", "files"],
    ):
        subprocess.run(["git", *command], cwd=folder, check=True, capture_output=True)


def median_ms(times: list[float]) -> str:
    return f"{statistics.median(times) * 1000:,.0f} ms"


def fill_cache(folder: Path) -> None:
    """Cache answers for every package, as a previous edit would have left them."""
    now = time.time()
    packages, vulnerabilities = (
        PackageCache.default(env_for(folder)),
        VulnerabilityCache(folder / "vulnerabilities.json"),
    )
    established = PackageInfo(True, first_release=now - 5 * 365 * 86400, releases=40)
    for ecosystem, names in (("pypi", PYPI_PACKAGES), ("npm", NPM_PACKAGES)):
        for name, version in names.items():
            packages.put(ecosystem, name, established, now)
            vulnerabilities.put((ecosystem, name, version), (), now)
    packages.save()
    vulnerabilities.save()


def env_for(cache: Path, offline: bool = False, project: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env[CACHE_DIR_ENV] = str(cache)
    if project is not None:
        env["CLAUDE_PROJECT_DIR"] = str(project)
    env.pop("NO_PROXY", None)
    env.pop("no_proxy", None)
    if offline:  # every request is refused at once, as on a machine without network
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[name] = "http://127.0.0.1:9"
    return env


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--network", action="store_true", help="also ask the real registries")
    args = parser.parse_args(argv)

    rows: list[tuple[str, str, str]] = []
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / "project"
        project.mkdir()

        def measure(label: str, size: str, path: Path, make_env, allowed=(0,)) -> None:
            times = []
            for _ in range(args.runs):
                env = make_env()
                seconds, code = run_hook(path, env)
                if code not in allowed:
                    raise SystemExit(f"{label}: the hook exited with {code}")
                times.append(seconds)
            rows.append((label, size, median_ms(times)))

        cache = Path(tmp) / "cache"
        fill_cache(cache)
        clean_env = lambda: env_for(cache, offline=True, project=project)  # noqa: E731

        start = time.perf_counter()
        for _ in range(args.runs):
            subprocess.run([sys.executable, "-c", "pass"], check=True)
        rows.append(("Python start alone (for reference)", "-", median_ms(
            [(time.perf_counter() - start) / args.runs]
        )))  # fmt: skip

        for size, lines in SIZES.items():
            for kind, source in (("Python", python_source), ("JavaScript", js_source)):
                name = f"{size}.{'py' if kind == 'Python' else 'js'}"
                path = project / name
                path.write_text(source(lines), encoding="utf-8")
                kb = path.stat().st_size / 1024
                measure(f"{kind} file, {lines:,} lines", f"{kb:,.0f} KB", path, clean_env)

        shell = Path(tmp) / "shell"
        shell_repository(shell)
        time.sleep(3)  # so the files of the repository are older than the commands
        install = f"npm install {' '.join(list(NPM_PACKAGES)[:3])}"
        after, before = "PostToolUse", "PreToolUse"
        for label, command, written, event in (
            ("After a command that only reads (`ls`)", "ls", False, after),
            ("After a command that changes nothing (`npm test`)", "npm test", False, after),
            ("After a command that writes one file of 50 lines", "python make.py", True, after),
            ("Before a command that installs nothing (`npm test`)", "npm test", False, before),
            ("Before installing 3 packages, answers cached", install, False, before),
        ):
            times = []
            for run in range(args.runs):
                if written:
                    path = shell / f"made{run}.py"
                    path.write_text(python_source(50), encoding="utf-8")
                env = env_for(cache, offline=True, project=shell)
                seconds, code = run_hook(None, env, command, shell, event)
                if code != 0:
                    raise SystemExit(f"{label}: the hook exited with {code}")
                times.append(seconds)
            rows.append((label, f"{SHELL_FILES} files in git", median_ms(times)))

        # When Claude finishes: nothing changed, and 50 files changed.
        transcript = Path(tmp) / "transcript.jsonl"
        stamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        transcript.write_text(json.dumps({"timestamp": stamp}), encoding="utf-8")
        for made in shell.glob("made*.py"):
            made.unlink()
        for count in (0, 50):
            for number in range(count):
                changed = shell / f"pkg{number % 20}" / f"module{number}.py"
                changed.write_text(python_source(200), encoding="utf-8")
            times = []
            for _ in range(args.runs):
                env = env_for(cache, offline=True, project=shell)
                seconds, code = run_hook(transcript, env, cwd=shell, event="Stop")
                if code != 0:
                    raise SystemExit(f"Stop: the hook exited with {code}")
                times.append(seconds)
            label = f"When Claude finishes, {count or 'no'} files of 200 lines changed"
            rows.append((label, f"{SHELL_FILES} files in git", median_ms(times)))

        deps = [
            ("requirements.txt", requirements(), len(PYPI_PACKAGES)),
            ("package.json", package_json(), len(NPM_PACKAGES)),
        ]
        for name, text, count in deps:
            path = project / name
            path.write_text(text, encoding="utf-8")
            label = f"{name}, {count} packages"
            measure(f"{label}, answers cached", "-", path, clean_env)
            measure(
                f"{label}, offline, first edit (nothing cached)",
                "-",
                path,
                lambda: env_for(Path(tempfile.mkdtemp(dir=tmp)), offline=True, project=project),
            )
            # After one failure, the hook skips the network for a few minutes (#94).
            offline_cache = Path(tempfile.mkdtemp(dir=tmp))
            run_hook(path, env_for(offline_cache, offline=True, project=project))
            measure(
                f"{label}, offline, next edits",
                "-",
                path,
                lambda cache=offline_cache: env_for(cache, offline=True, project=project),
            )
            if args.network:
                # Real answers can report old versions with known vulnerabilities (exit 2):
                # only the time matters here.
                measure(
                    f"{label}, online (nothing cached)",
                    "-",
                    path,
                    lambda: env_for(Path(tempfile.mkdtemp(dir=tmp)), project=project),
                    allowed=(0, 2),
                )

    machine = platform.processor() or platform.machine()
    system = f"{platform.system()} {platform.release()}"
    print(f"Python {platform.python_version()}, {system}, {machine}, median of {args.runs} runs\n")
    print("| Case | Size | Time |")
    print("|---|---|---|")
    for label, size, value in rows:
        print(f"| {label} | {size} | {value} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
