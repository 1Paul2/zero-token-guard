"""The `.zero-token-guard.toml` config file (issue #22).

The file is looked for in the project root, then in the user's home folder; the first one
found is used. Every setting is optional:

    min_severity = "high"        # low, medium, high or critical
    max_findings = 5             # findings listed in one message (the rest: "+N more")
    max_file_size = 1000000      # bytes; larger files are skipped
    time_budget = 5              # seconds the hook may spend on one edit
    repeat_limit = 2             # times the same finding is reported per session (0 = always)
    review_at_end = true         # review the changed files once before Claude finishes
    ignore = ["generated/", "*.min.js"]

    [detectors]                  # turn built-in detectors on or off
    secrets = true
    personal-data = true
    packages = true
    python = true
    javascript = true

    [personal-data]
    allow = ["me@company.com", "company.com"]   # addresses or domains meant to be public

    [commit-email]
    mode = "warn"                # warn, block or off (#29)
    allow = ["me@company.com"]

A broken file never stops the tool: a file that is not valid TOML is ignored, a setting with
a wrong value keeps its default, and each problem is listed in `Config.problems` so the hook
and `doctor` can show one short warning.
"""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from zero_token_guard.detectors import (
    AgentConfigDetector,
    ContainersDetector,
    CSharpRulesDetector,
    Detector,
    FirebaseDetector,
    GoRulesDetector,
    HiddenTextDetector,
    JavaRulesDetector,
    JavaScriptRulesDetector,
    PackagesDetector,
    PersonalDataDetector,
    PhpRulesDetector,
    PythonRulesDetector,
    RubyRulesDetector,
    SecretsDetector,
    ShellDetector,
    SourcesDetector,
    SupabaseDetector,
    TemplatesDetector,
    TerraformDetector,
    VulnerabilitiesDetector,
    WorkflowsDetector,
)
from zero_token_guard.filters import DEFAULT_MAX_BYTES
from zero_token_guard.findings import DEFAULT_MIN_SEVERITY, Severity
from zero_token_guard.formatter import DEFAULT_MAX_FINDINGS, one_line
from zero_token_guard.limits import DEFAULT_TIME_BUDGET, HOOK_TIMEOUT
from zero_token_guard.session import DEFAULT_REPEAT_LIMIT

CONFIG_NAME = ".zero-token-guard.toml"

#: Detector names, as written in the `[detectors]` table, in the order they run.
DETECTOR_NAMES = (
    "secrets", "personal-data", "packages", "vulnerabilities", "sources", "python",
    "javascript", "php", "go", "java", "csharp", "ruby", "templates", "workflows",
    "containers", "supabase", "firebase", "terraform", "shell", "agent-config", "hidden-text",
)  # fmt: skip

COMMIT_EMAIL_MODES = ("warn", "block", "off")

#: The time budget must leave Claude Code's own hook timeout plenty of room.
MAX_TIME_BUDGET = HOOK_TIMEOUT / 2

TOP_LEVEL_KEYS = frozenset(
    {
        "min_severity", "max_findings", "max_file_size", "time_budget", "repeat_limit",
        "review_at_end",
        "ignore", "detectors", "personal-data", "commit-email",
    }
)  # fmt: skip


@dataclass(frozen=True)
class Config:
    min_severity: Severity = DEFAULT_MIN_SEVERITY
    max_findings: int = DEFAULT_MAX_FINDINGS
    max_file_size: int = DEFAULT_MAX_BYTES
    time_budget: float = DEFAULT_TIME_BUDGET
    #: None: report a finding every time (no session memory).
    repeat_limit: int | None = DEFAULT_REPEAT_LIMIT
    #: Scan every file changed in the session before Claude finishes (`review.py`).
    review_at_end: bool = True
    ignore: tuple[str, ...] = ()
    #: Detectors turned off in `[detectors]`.
    disabled: frozenset[str] = frozenset()
    personal_data_allow: tuple[str, ...] = ()
    commit_email_mode: str = "warn"
    commit_email_allow: tuple[str, ...] = ()
    #: The file the settings came from (None: defaults only).
    path: Path | None = None
    #: Short descriptions of what was wrong in the file; each wrong setting kept its default.
    problems: tuple[str, ...] = field(default=(), compare=False)

    def detectors(self) -> list[Detector]:
        """The enabled built-in detectors, configured with this file's settings."""
        factories = {
            "secrets": SecretsDetector,
            "personal-data": lambda: PersonalDataDetector(self.personal_data_allow),
            "packages": PackagesDetector,
            "vulnerabilities": VulnerabilitiesDetector,
            "sources": SourcesDetector,
            "python": PythonRulesDetector,
            "javascript": JavaScriptRulesDetector,
            "php": PhpRulesDetector,
            "go": GoRulesDetector,
            "java": JavaRulesDetector,
            "csharp": CSharpRulesDetector,
            "ruby": RubyRulesDetector,
            "templates": TemplatesDetector,
            "workflows": WorkflowsDetector,
            "containers": ContainersDetector,
            "supabase": SupabaseDetector,
            "firebase": FirebaseDetector,
            "terraform": TerraformDetector,
            "shell": ShellDetector,
            "agent-config": AgentConfigDetector,
            "hidden-text": HiddenTextDetector,
        }
        return [factories[name]() for name in DETECTOR_NAMES if name not in self.disabled]

    def warning(self) -> str:
        """One short line about the problems in the file, or an empty string."""
        if not self.problems:
            return ""
        name = self.path.name if self.path else CONFIG_NAME
        return one_line(f"{name}: {'; '.join(self.problems)} (defaults used)")


def find_config(project_root: Path, env: Mapping[str, str] | None = None) -> Path | None:
    """The config file to use: the project's, else the user's, else None."""
    for folder in (project_root, home_dir(env)):
        if folder is None:
            continue
        candidate = folder / CONFIG_NAME
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def home_dir(env: Mapping[str, str] | None = None) -> Path | None:
    env = os.environ if env is None else env
    home = env.get("USERPROFILE") or env.get("HOME")
    return Path(home) if home else None


def load_config(project_root: Path, env: Mapping[str, str] | None = None) -> Config:
    """Read the config for `project_root`. Never raises."""
    path = find_config(project_root, env)
    if path is None:
        return Config()
    try:
        text = path.read_text(encoding="utf-8-sig")
        data = tomllib.loads(text)
    except (OSError, UnicodeDecodeError):
        return Config(path=path, problems=("cannot be read",))
    except tomllib.TOMLDecodeError as error:
        line = _error_line(error, text)
        where = f" (line {line})" if line else ""
        return Config(path=path, problems=(f"not valid TOML{where}",))
    return parse_config(data, path)


#: Python 3.11 to 3.13 only give the line inside the message: "... (at line 2, column 16)",
#: or "... (at end of document)" when the file ends too early.
ERROR_LINE = re.compile(r"\bat line (\d+)\b")
AT_END = "at end of document"


# Correccion - Poll: find the line of a TOML error on Python 3.11 to 3.13 too
def _error_line(error: tomllib.TOMLDecodeError, text: str = "") -> int | None:
    """The line of a TOML error. Only the number is taken from the message, never its text,
    which may quote part of the file. An error at the end of the document is on its last
    line, as Python 3.14 reports it."""
    line = getattr(error, "lineno", None)  # Python 3.14 and later
    if isinstance(line, int):
        return line
    message = str(error)
    match = ERROR_LINE.search(message)
    if match:
        return int(match.group(1))
    return text.count("\n") + 1 if AT_END in message and text else None


def parse_config(data: Mapping[str, Any], path: Path | None = None) -> Config:
    """Build a Config from parsed TOML. Wrong settings keep their default."""
    problems: list[str] = []
    values: dict[str, Any] = {}

    def wrong(key: str, expected: str) -> None:
        problems.append(f"{key} must be {expected}")

    for key in sorted(set(data) - TOP_LEVEL_KEYS):
        problems.append(f"unknown setting {key}")

    if "min_severity" in data:
        try:
            values["min_severity"] = Severity.parse(str(data["min_severity"]))
        except ValueError:
            wrong("min_severity", "low, medium, high or critical")

    for key, low, high in (("max_findings", 1, 100), ("max_file_size", 1, 100_000_000)):
        if key in data:
            value = data[key]
            if _is_int(value) and low <= value <= high:
                values[key] = value
            else:
                wrong(key, f"a whole number from {low} to {high}")

    if "time_budget" in data:
        value = data["time_budget"]
        if _is_number(value) and 0 < value <= MAX_TIME_BUDGET:
            values["time_budget"] = float(value)
        else:
            wrong("time_budget", f"a number of seconds above 0 and up to {MAX_TIME_BUDGET:g}")

    if "repeat_limit" in data:
        value = data["repeat_limit"]
        if _is_int(value) and value >= 0:
            values["repeat_limit"] = value or None
        else:
            wrong("repeat_limit", "a whole number, 0 or more")

    if "review_at_end" in data:
        if isinstance(data["review_at_end"], bool):
            values["review_at_end"] = data["review_at_end"]
        else:
            wrong("review_at_end", "true or false")

    if "ignore" in data:
        patterns = _string_list(data["ignore"])
        if patterns is None:
            wrong("ignore", "a list of patterns")
        else:
            values["ignore"] = patterns

    detectors = data.get("detectors")
    if detectors is not None:
        if not isinstance(detectors, dict):
            wrong("detectors", "a table such as [detectors]")
        else:
            disabled = set()
            for name, enabled in detectors.items():
                if name not in DETECTOR_NAMES:
                    problems.append(f"unknown detector {name}")
                elif not isinstance(enabled, bool):
                    wrong(f"detectors.{name}", "true or false")
                elif not enabled:
                    disabled.add(name)
            values["disabled"] = frozenset(disabled)

    allow = _table_list(data, "personal-data", "allow", problems, {"allow"})
    if allow is not None:
        values["personal_data_allow"] = allow

    commit = data.get("commit-email")
    if isinstance(commit, dict) and "mode" in commit:
        mode = commit["mode"]
        if mode in COMMIT_EMAIL_MODES:
            values["commit_email_mode"] = mode
        else:
            wrong("commit-email.mode", "warn, block or off")
    allow = _table_list(data, "commit-email", "allow", problems, {"allow", "mode"})
    if allow is not None:
        values["commit_email_allow"] = allow

    return Config(**values, path=path, problems=tuple(problems))


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _string_list(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return tuple(item for item in value if item.strip())


def _table_list(
    data: Mapping[str, Any], table: str, key: str, problems: list[str], known: set[str]
) -> tuple[str, ...] | None:
    section = data.get(table)
    if section is None:
        return None
    if not isinstance(section, dict):
        problems.append(f"{table} must be a table such as [{table}]")
        return None
    for unknown in sorted(set(section) - known):
        problems.append(f"unknown setting {table}.{unknown}")
    if key not in section:
        return None
    values = _string_list(section[key])
    if values is None:
        problems.append(f"{table}.{key} must be a list of strings")
    return values
