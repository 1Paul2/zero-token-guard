"""Rules for what a program lets others do in the computer.

- ZTG-JS-019 An Electron window where a web page can run programs: `nodeIntegration: true`,
  `contextIsolation: false` or `webSecurity: false`.
- ZTG-JS-020 A file or folder that any user of the computer can change: `fs.chmod(path, 0o777)`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.views import Views, call_arguments, split_values
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.rules import Rule

ELECTRON_RULE = js_rule(
    "ZTG-JS-019",
    "Electron window that can run programs",
    "CWE-1188",
    "A02",
    "keep the default options, and give the page only what it needs with contextBridge in a "
    "preload file",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)
PERMISSIONS_RULE = js_rule(
    "ZTG-JS-020",
    "File that any user can change",
    "CWE-732",
    "A01",
    "give only the permissions that are needed, e.g. 0o640 for a file or 0o750 for a folder",
    "Authorization_Cheat_Sheet",
)

ELECTRON_OPTION = re.compile(
    r"\b(?:nodeIntegration\s*:\s*true|(?:contextIsolation|webSecurity)\s*:\s*false)\b"
)
ELECTRON = re.compile(r"\bwebPreferences\b|\bBrowserWindow\b|['\"]electron['\"]")
CHMOD = re.compile(
    r"(?<![\w$.])(?:fs|fsp|fsPromises)(?:\s*\.\s*promises)?\s*\.\s*f?chmod(?:Sync)?\s*\("
)
#: `0o777`, `'777'` or `0777`, where the last digit lets others write. Not `0o1777`, as /tmp.
OTHERS_WRITE = re.compile(r"(?:0o?|['\"]0?)[0-7]{2}[2367]['\"]?")


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if ELECTRON.search(views.text):
        for match in ELECTRON_OPTION.finditer(views.code):
            yield ELECTRON_RULE, match.start()
    if "chmod" not in views.code or for_development(views.path):
        return
    for match in CHMOD.finditer(views.code):
        span = call_arguments(views, match.end())
        arguments = split_values(views, *span) if span else []
        if len(arguments) > 1 and OTHERS_WRITE.fullmatch(views.text[slice(*arguments[1])].strip()):
            yield PERMISSIONS_RULE, match.start()
