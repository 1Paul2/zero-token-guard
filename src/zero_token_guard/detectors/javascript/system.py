"""Rules for what a program lets others do in the computer.

- ZTG-JS-019 An Electron window where a web page can run programs: `nodeIntegration: true`,
  `contextIsolation: false` or `webSecurity: false`.
- ZTG-JS-020 A file or folder that any user of the computer can change: `fs.chmod(path, 0o777)`.
- ZTG-JS-039 An upload saved in a public folder with the name that the client chose
  (`file.originalname` in `multer.diskStorage`, `fs.writeFile`, the `mv()` of
  express-fileupload): a page or a script sent as `x.html` is then served by the site. In another
  folder, ZTG-JS-040 of medium severity.
- ZTG-JS-041 `multer` without `limits` and without `fileFilter`: any type and any size is
  accepted. Medium severity.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.views import Views, call_arguments, split_values
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.findings import Severity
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

PUBLIC_UPLOAD_RULE = js_rule(
    "ZTG-JS-039",
    "Upload saved in a public folder with the client's name",
    "CWE-434",
    "A06",
    "save the file with a name made by the server (crypto.randomUUID()) outside of public folders",
    "File_Upload_Cheat_Sheet",
)
UPLOAD_NAME_RULE = js_rule(
    "ZTG-JS-040",
    "Upload saved with the client's file name",
    "CWE-434",
    "A06",
    "save the file with a name made by the server, such as crypto.randomUUID()",
    "File_Upload_Cheat_Sheet",
    Severity.MEDIUM,
)
UPLOAD_LIMITS_RULE = js_rule(
    "ZTG-JS-041",
    "Upload without limits of size or type",
    "CWE-434",
    "A06",
    "give multer limits: { fileSize: ... } and a fileFilter that accepts only the expected types",
    "File_Upload_Cheat_Sheet",
    Severity.MEDIUM,
)
#: The name of the file as the client sent it: multer, formidable, express-fileupload.
CLIENT_NAME = re.compile(
    r"\boriginal(?:name|Filename)\b|\breq\s*\.\s*files\s*\.\s*\w+\s*\.\s*name\b"
)
#: In `file.mv(...)` of express-fileupload, `file.name` is the name sent by the client too.
MOVED_NAME = re.compile(r"\b(?:files?|upload\w*|avatar|image|attachment)\s*\.\s*name\b")
PUBLIC_FOLDER = re.compile(r"""(?:^|['"`/\\])(?:public|static|www|wwwroot|htdocs)\b""")
DISK_STORAGE = re.compile(r"\bdiskStorage\s*\(")
FILENAME_OPTION = re.compile(r"\bfilename\s*:\s*")
DESTINATION_OPTION = re.compile(r"\b(?:destination|dest)\s*:\s*")
SAVE_FILE = re.compile(
    r"\b(?:writeFile|rename|copyFile)(?:Sync)?\s*\(|\bcreateWriteStream\s*\(|\.\s*mv\s*\("
)
UPLOAD_WORDS = re.compile(r"original(?:name|Filename)|multer|\.mv\(|\.name\b")
MULTER = re.compile(r"(?<![\w$.])multer\s*\(")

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
    if UPLOAD_WORDS.search(views.text) and not for_development(views.path):
        yield from _uploads(views)
    if "chmod" not in views.code or for_development(views.path):
        return
    for match in CHMOD.finditer(views.code):
        span = call_arguments(views, match.end())
        arguments = split_values(views, *span) if span else []
        if len(arguments) > 1 and OTHERS_WRITE.fullmatch(views.text[slice(*arguments[1])].strip()):
            yield PERMISSIONS_RULE, match.start()


def _uploads(views: Views) -> Iterator[tuple[Rule, int]]:
    for storage in DISK_STORAGE.finditer(views.code):
        span = call_arguments(views, storage.end())
        if span is None:
            continue
        name = FILENAME_OPTION.search(views.code, *span)
        value = views.text[name.end() : _value_end(views, name.end(), span[1])] if name else ""
        if CLIENT_NAME.search(value):
            folder = DESTINATION_OPTION.search(views.code, *span)
            where = (
                views.text[folder.end() : _value_end(views, folder.end(), span[1])]
                if folder
                else ""
            )
            public = PUBLIC_FOLDER.search(where)
            yield (PUBLIC_UPLOAD_RULE if public else UPLOAD_NAME_RULE), name.start()
    for match in SAVE_FILE.finditer(views.code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        values = split_values(views, *span)
        path = views.text[slice(*values[0])] if values else ""
        moved = match.group().lstrip(". \t").startswith("mv") and MOVED_NAME.search(path)
        if CLIENT_NAME.search(path) or moved:
            yield (
                (PUBLIC_UPLOAD_RULE if PUBLIC_FOLDER.search(path) else UPLOAD_NAME_RULE),
                match.start(),
            )
    for match in MULTER.finditer(views.code):
        span = call_arguments(views, match.end())
        options = views.code[slice(*span)] if span else ""
        if not re.search(r"\b(?:limits|fileFilter)\b", options):
            yield UPLOAD_LIMITS_RULE, match.start()


def _value_end(views: Views, start: int, end: int) -> int:
    """Where the value of an option ends: its comma, or the `}` of the object."""
    depth = 0
    for j in range(start, end):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif char == "," and depth == 0:
            return j
    return end
