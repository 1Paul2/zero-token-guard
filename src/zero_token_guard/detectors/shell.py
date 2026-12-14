"""Rules for shell scripts: `.sh`, `.bash`, `.zsh`, PowerShell `.ps1`, and files whose first
line is a shell `#!` (#162). Works offline.

Scripts written by agents are often run with administrator rights, so a mistake in them
reaches the whole machine.

- ZTG-SH-001 A script downloaded over plain `http://` and run (`curl http://... | sudo bash`):
  anyone on the network can change it on the way.
- ZTG-SH-002 (medium) A script downloaded over HTTPS and run without checking it. This is the
  documented way to install some tools (rustup, uv, Homebrew), but the script can change at
  any time.
- ZTG-SH-003 `eval` of the arguments of the script, or `Invoke-Expression` of a variable.
- ZTG-SH-004 Files that every user can change (`chmod 777`, `chmod -R a+w`).
- ZTG-SH-005 Certificate checks turned off (`curl -k`, `wget --no-check-certificate`,
  `-SkipCertificateCheck`), except for addresses of the same machine.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.sources import downloads_and_runs
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "shell"


def _rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet, DETECTOR_NAME)
    )


HINT_DOWNLOAD = (
    "download a fixed version, check its sha256 (echo '<hash> file' | sha256sum -c) and only "
    "then run it, or install it from the package manager"
)
PLAIN_HTTP_RULE = _rule(
    "ZTG-SH-001",
    "Script downloaded over plain HTTP and run",
    Severity.HIGH,
    "CWE-494",
    "A08",
    f"use https://, and {HINT_DOWNLOAD}",
    "Vulnerable_Dependency_Management_Cheat_Sheet",
)
DOWNLOAD_RULE = _rule(
    "ZTG-SH-002",
    "Downloaded script run without a check",
    Severity.MEDIUM,
    "CWE-494",
    "A08",
    HINT_DOWNLOAD,
    "Vulnerable_Dependency_Management_Cheat_Sheet",
)
EVAL_RULE = _rule(
    "ZTG-SH-003",
    "Arguments of the script run as code",
    Severity.HIGH,
    "CWE-95",
    "A05",
    'run the command directly with its arguments quoted ("$@"), or check them against a '
    "list of allowed values; never pass them to eval or Invoke-Expression",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)
WORLD_WRITABLE_RULE = _rule(
    "ZTG-SH-004",
    "Files that every user can change",
    Severity.HIGH,
    "CWE-732",
    "A01",
    "give write access only to the owner (chmod 755 for folders, 644 for files) and change "
    "the owner with chown when another user needs it",
    "File_Upload_Cheat_Sheet",
)
NO_TLS_CHECK_RULE = _rule(
    "ZTG-SH-005",
    "Certificate check turned off",
    Severity.HIGH,
    "CWE-295",
    "A07",
    "keep the check on; for an internal certificate, pass its authority with --cacert "
    "(curl), --ca-certificate (wget) or import it into the trusted store",
    "Transport_Layer_Security_Cheat_Sheet",
)

SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1"}
SHEBANG = re.compile(r"#![^\n]*\b(?:sh|bash|zsh|dash|ksh|ash|pwsh|powershell)\b")
PLAIN_HTTP = re.compile(r"\bhttp://(?!(?:localhost|127\.0\.0\.1|\[::1\])[:/\s\"']|\S*\$)")
#: `eval "$1"`, `eval $@`, `eval "${*}"`: the whole text to run is an argument. Code built
#: around an argument (`eval "function $1 { ... }"`) is a common way to write functions in
#: shell libraries, so it is not reported.
EVAL_ARGUMENTS = re.compile(
    r"""(?:^\s*|[;&|({]\s*|\b(?:then|do|else)\s+)eval\s+(["']?)\$(?:[1-9@*]|\{[1-9@*]\})\1\s*(?:[;&|)}]|$)"""
)
#: `Invoke-Expression $command`, `iex $x`, `Invoke-Expression -Command $args[0]`.
INVOKE_VARIABLE = re.compile(
    r"\b(?:Invoke-Expression|iex)\s+(?:-Command\s+)?[\"(]?\$(?!true\b|false\b|null\b)\w",
    re.IGNORECASE,
)
CHMOD = re.compile(r"\bchmod\s+((?:-\w+\s+)*)(\S+)")
#: Numeric modes where others can write: 777, 666, 0777, 2777; but not 1777 (the sticky bit
#: of shared folders such as /tmp).
WRITABLE_NUMBER = re.compile(r"[0-7]?[0-7][0-7][2367]")
WRITABLE_SYMBOLS = re.compile(r"(?:^|,)(?:[ugo]*[ao][ugo]*)[+=][rwxXst]*w")
CURL = re.compile(r"\bcurl\b([^|;&]*)")
CURL_INSECURE = re.compile(r"(?:^|\s)(?:--insecure|-[A-Za-z]*k[A-Za-z]*)(?=\s|$)")
NO_TLS_CHECK = re.compile(
    r"\bwget\b[^|;&]*--no-check-certificate"
    r"|-SkipCertificateCheck\b"
    r"|ServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}"
    r"|\bgit\b[^|;&]*\bhttp\.sslVerify[=\s]+[\"']?false"
    r"|\bGIT_SSL_NO_VERIFY=[\"']?(?:1|true)\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED=[\"']?0\b"
    r"|\bnpm\s+config\s+set\s+strict-ssl\s+false",
    re.IGNORECASE,
)
LOCAL_ADDRESS = re.compile(
    r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|host\.docker\.internal)(?:[:/]|$)",
    re.IGNORECASE,
)
URL = re.compile(r"https?://[^\s\"'|;&)]+")
PRINT = re.compile(r"\s*(?:echo|printf|Write-Host|Write-Output)\b", re.IGNORECASE)
NO_OP = re.compile(r"\s*:(?:\s|$)")
#: `<<EOF`, `<<-'EOF'`; not `<<<` (a here string) nor `1<<2` (a shift).
HEREDOC = re.compile(r"(?<![<\w])<<-?\s*[\"']?([A-Za-z_]\w*)[\"']?")


def is_script(path: Path, text: str) -> bool:
    return path.suffix.casefold() in SCRIPT_SUFFIXES or SHEBANG.match(text) is not None


class ShellDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        # Files without an extension are read too, for scripts with a `#!` line.
        return path.suffix.casefold() in SCRIPT_SUFFIXES or not path.suffix

    def scan(self, source: SourceFile) -> list[Finding]:
        if not is_script(source.path, source.text):
            return []
        found: list[Finding] = []
        for line, command in commands(source.text):
            found += _check(command, source.path, line)
        return found


def _check(command: str, path: Path, line: int) -> Iterator[Finding]:
    if PRINT.match(command) and "|" not in _unquoted(command):
        return  # text that is only printed
    if downloads_and_runs(command):
        rule = PLAIN_HTTP_RULE if PLAIN_HTTP.search(command) else DOWNLOAD_RULE
        yield rule.finding(path, line)
    elif EVAL_ARGUMENTS.search(command) or INVOKE_VARIABLE.search(command):
        yield EVAL_RULE.finding(path, line)
    for chmod in CHMOD.finditer(command):
        mode = chmod.group(2).strip("\"'")
        if _writable_by_others(mode):
            yield WORLD_WRITABLE_RULE.finding(
                path, line, f"{WORLD_WRITABLE_RULE.title}: chmod {mode}"
            )
            break
    if _turns_off_tls_check(command):
        yield NO_TLS_CHECK_RULE.finding(path, line)


def _writable_by_others(mode: str) -> bool:
    if WRITABLE_NUMBER.fullmatch(mode):
        return not (len(mode) == 4 and int(mode[0]) & 1)  # the sticky bit, as in /tmp
    return WRITABLE_SYMBOLS.search(mode) is not None


def _turns_off_tls_check(command: str) -> bool:
    if NO_TLS_CHECK.search(command):
        return True
    for curl in CURL.finditer(command):
        arguments = curl.group(1)
        if CURL_INSECURE.search(arguments):
            urls = URL.findall(arguments)
            if not urls or not all(LOCAL_ADDRESS.match(url) for url in urls):
                return True
    return False


def commands(text: str) -> Iterator[tuple[int, str]]:
    """Each logical line of a script with the line where it starts: lines that end with `\\`
    (or a backtick in PowerShell) are joined, comments are removed, and the text of heredocs
    (`cat <<EOF ... EOF`) and of `:` lines, which some scripts use as comments, is skipped."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start = index
        parts = []
        while True:
            line = lines[index]
            stripped = line.rstrip()
            index += 1
            if stripped.endswith(("\\", "`")) and index < len(lines):
                parts.append(stripped[:-1])
                continue
            parts.append(line)
            break
        command = _without_comment(" ".join(parts))
        heredoc = HEREDOC.search(command)
        if heredoc and not re.match(r"\s*(?:sh|bash|zsh|sudo\s+bash|sudo\s+sh)\b", command):
            end = heredoc.group(1)
            while index < len(lines) and lines[index].strip() != end:
                index += 1
            index += 1
        if command.strip() and not NO_OP.match(command):
            yield start + 1, command


def _unquoted(command: str) -> str:
    """The command without the text inside its quotes."""
    return re.sub(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"", "''", command)


def _without_comment(line: str) -> str:
    """The line up to a `#` that starts a comment: at the start or after a space, outside
    quotes."""
    quote = None
    for position, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char == "#" and (position == 0 or line[position - 1] in " \t;"):
            return line[:position]
    return line
