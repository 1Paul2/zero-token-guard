"""Output that HTML templates insert without escaping it (#155).

Template engines escape every value they insert in a page, unless the template asks them not
to. Then a value that holds `<script>` runs in the browser of whoever opens the page.

- ZTG-TPL-001 A value inserted without escaping: `|safe` (Jinja2, Django, Nunjucks), `|raw`
  (Twig), `{% autoescape off %}`, `{{{ value }}}` and `{{& value }}` (Handlebars, Mustache),
  `<%- value %>` (EJS, except `include`), `{!! value !!}` (Blade), and `raw`, `html_safe`
  and `<%== %>` (ERB).
- ZTG-TPL-002 (medium) The same with a value that is HTML prepared by the application: a name
  such as `body_html`, `page.content` or `field.help_text`, the `body` of a layout, a text of
  the site settings (`site.footer`), or a value rendered by a filter such as `markdown`. It
  is usually safe when that HTML comes from a trusted source.

Fixed texts, values passed through a filter that escapes or cleans them (`tojson`, `escape`,
`bleach`, `sanitize`...) and `{% autoescape off %}` around plain text (a text email) are not
reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "templates"

UNESCAPED_RULE = register(
    Rule(
        rule_id="ZTG-TPL-001",
        title="Template output without escaping",
        severity=Severity.HIGH,
        cwe="CWE-79",
        owasp="A05",
        fix_hint=(
            "let the template escape the value ({{ value }}), or clean it with a sanitizer "
            "such as bleach or DOMPurify before marking it safe"
        ),
        cheat_sheet="Cross_Site_Scripting_Prevention_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)
PREPARED_HTML_RULE = register(
    Rule(
        rule_id="ZTG-TPL-002",
        title="Prepared HTML inserted without escaping",
        severity=Severity.MEDIUM,
        cwe="CWE-79",
        owasp="A05",
        fix_hint=(
            "make sure that HTML comes only from trusted text, or clean it with a sanitizer "
            "such as bleach before marking it safe"
        ),
        cheat_sheet="Cross_Site_Scripting_Prevention_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)

#: The engines whose syntax each kind of file can hold.
JINJA, MUSTACHE, EJS, BLADE, ERB = "jinja", "mustache", "ejs", "blade", "erb"
ENGINES_BY_SUFFIX = {
    ".html": (JINJA, MUSTACHE, EJS),
    ".htm": (JINJA, MUSTACHE, EJS),
    ".jinja": (JINJA,),
    ".jinja2": (JINJA,),
    ".j2": (JINJA,),
    ".njk": (JINJA,),
    ".twig": (JINJA,),
    ".hbs": (MUSTACHE,),
    ".handlebars": (MUSTACHE,),
    ".mustache": (MUSTACHE,),
    ".ejs": (EJS,),
    ".erb": (ERB,),
}

#: `{{ value | filter | safe }}`, also with arguments and the `-` that trims spaces.
JINJA_OUTPUT = re.compile(r"\{\{-?(.*?)-?\}\}", re.DOTALL)
JINJA_UNSAFE = re.compile(r"\|\s*(?:safe|raw)\s*(?=\||$)")
AUTOESCAPE_OFF = re.compile(r"\{%-?\s*autoescape\s+(?:off|false)\s*-?%\}", re.IGNORECASE)
MUSTACHE_TRIPLE = re.compile(r"\{\{\{~?(.*?)~?\}\}\}|\{\{&(.*?)\}\}", re.DOTALL)
EJS_UNESCAPED = re.compile(r"<%-(.*?)[-_]?%>", re.DOTALL)
BLADE_UNESCAPED = re.compile(r"\{!!(.*?)!!\}", re.DOTALL)
ERB_UNESCAPED = re.compile(r"<%==(.*?)-?%>", re.DOTALL)
ERB_OUTPUT = re.compile(r"<%=(?!=)(.*?)-?%>", re.DOTALL)
ERB_RAW = re.compile(r"^\s*raw[\s(]|\.html_safe\b")

#: Filters or helpers that escape or clean the value, after which it is safe to insert.
CLEANER_NAMES = (
    r"tojson|json_script|escape\w*|e|force_escape|striptags|strip_tags|urlencode|bleach\w*|"
    r"clean\w*|sanitize\w*|purify|h|html_escape|htmlspecialchars|htmlentities"
)
CLEANERS = re.compile(
    rf"\|\s*(?:{CLEANER_NAMES})\b|(?<![\w$])(?:[\w$]+\.)*(?:{CLEANER_NAMES})\s*\("
)
#: Filters that turn text into HTML: the value is prepared HTML (medium severity).
RENDERERS = re.compile(
    r"(?<![\w$])(?:\w*markdown\w*|md|wikify|render\w*|rst\w*|textile|commonmark|linebreaks\w*)\b"
)
#: Names of values that hold HTML prepared by the application.
PREPARED_NAME = re.compile(
    r"(?i)html|markup|svg|rendered|content|icon|help_?text|description|qr_?code"
)
#: Values written by whoever runs the site, in its settings: `site.footer`, `settings.banner`.
SITE_SETTING = re.compile(r"^\s*(?:site|settings|config|conf)\s*[.\[]")
LAYOUT_BODY = re.compile(r"^\s*(?:body|yield|contents?)\s*(?:\(\s*\))?\s*$")
HTML_TAG = re.compile(r"<[A-Za-z][\w-]*[\s/>]")
COMMENTS = re.compile(r"\{#.*?#\}|<!--.*?-->|\{\{!--.*?--\}\}|<%#.*?%>|\{\{--.*?--\}\}", re.DOTALL)
CONSTANT = re.compile(r"""^\s*(?:"[^"]*"|'[^']*'|\d+)\s*$""")


def engines(path: Path) -> tuple[str, ...]:
    name = path.name.casefold()
    if name.endswith(".blade.php"):
        return (BLADE,)
    if name.endswith((".html.erb", ".erb")):
        return (ERB,)
    return ENGINES_BY_SUFFIX.get(path.suffix.casefold(), ())


class TemplatesDetector(Detector):
    """Values that HTML templates insert without escaping them. Works offline."""

    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return bool(engines(path))

    def scan(self, source: SourceFile) -> list[Finding]:
        text = _without_comments(source.text)
        findings = []
        seen = set()
        for offset, value in _unescaped(text, engines(source.path)):
            rule = _rule_for(value)
            if rule is None:
                continue
            line = text.count("\n", 0, offset) + 1
            if (rule.rule_id, line) in seen:
                continue
            seen.add((rule.rule_id, line))
            shown = " ".join(value.split())
            shown = shown if len(shown) <= 60 else shown[:57] + "..."
            message = f"{rule.title}: {shown}" if shown else rule.title
            findings.append(rule.finding(source.path, line, message))
        return findings


def _unescaped(text: str, kinds: tuple[str, ...]) -> Iterator[tuple[int, str]]:
    """Each value inserted without escaping, as (offset, the value as written)."""
    if JINJA in kinds:
        for match in JINJA_OUTPUT.finditer(text):
            inside = match.group(1)
            unsafe = JINJA_UNSAFE.search(inside.rstrip())
            if unsafe:
                yield match.start(), inside[: unsafe.start()].strip()
        for match in AUTOESCAPE_OFF.finditer(text):
            end = re.compile(r"\{%-?\s*endautoescape").search(text, match.end())
            block = text[match.end() : end.start() if end else len(text)]
            if HTML_TAG.search(block):  # a text email has no tags: nothing to escape
                yield match.start(), "autoescape off"
    if MUSTACHE in kinds:
        for match in MUSTACHE_TRIPLE.finditer(text):
            yield match.start(), (match.group(1) or match.group(2) or "").strip()
    if EJS in kinds:
        for match in EJS_UNESCAPED.finditer(text):
            value = match.group(1).strip()
            if not re.match(r"(?:include|partial)\b", value):
                yield match.start(), value
    if BLADE in kinds:
        for match in BLADE_UNESCAPED.finditer(text):
            yield match.start(), match.group(1).strip()
    if ERB in kinds:
        for match in ERB_UNESCAPED.finditer(text):
            yield match.start(), match.group(1).strip()
        for match in ERB_OUTPUT.finditer(text):
            value = match.group(1).strip()
            if ERB_RAW.search(value):
                value = re.sub(r"^raw[\s(]+|\)?\s*$|\.html_safe\b", "", value).strip()
                yield match.start(), value


def _rule_for(value: str) -> Rule | None:
    """Which rule the value breaks, or None when it is fixed or cleaned."""
    if value == "autoescape off":
        return UNESCAPED_RULE
    if not value or CONSTANT.match(value) or CLEANERS.search(value):
        return None
    if RENDERERS.search(value) or LAYOUT_BODY.match(value):
        return PREPARED_HTML_RULE
    name = re.split(r"[|(\s]", value, maxsplit=1)[0].rsplit(".", 1)[-1]
    if PREPARED_NAME.search(name) or SITE_SETTING.match(value):
        return PREPARED_HTML_RULE
    return UNESCAPED_RULE


def _without_comments(text: str) -> str:
    """The text with template and HTML comments blanked, keeping every line."""

    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group())

    return COMMENTS.sub(blank, text)
