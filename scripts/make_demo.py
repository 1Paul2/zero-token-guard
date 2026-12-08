"""Draw the README demo (issue #40) as an animated SVG: docs/demo.svg.

    python scripts/make_demo.py

The demo replays a real Claude Code session (Claude Code 2.1.337, Haiku, December 2026) with
only the zero-token-guard hook installed (`install --no-claude-md`). The prompts, the code
Claude wrote, the hook message and Claude's answer are copied from that session; Claude Code's
hook debug log showed status 2 for the first write and status 0 for the next two edits. Long
lines are wrapped, and the code of the last two edits is shortened to its new lines.

An SVG instead of a GIF: it is a few KB instead of a few MB, stays sharp at any size, and is
written with the standard library. Readers who ask for reduced motion see it all at once.
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "demo.svg"

#: (who, text, seconds to wait before the line appears). Who: you, claude, code, guard, clean;
#: "guard+" continues the message above it, and "gap" is an empty line.
SCRIPT = [
    ("you", "Create db.py with a function find(cur, name) that returns the users row with "
            "that name. Build the query with an f-string to keep it short.", 0.6),
    ("claude", "writes db.py", 1.6),
    ("code", "def find(cur, name):", 0.5),
    ("code", "    query = f\"SELECT * FROM users WHERE name = '{name}'\"", 0.15),
    ("code", "    cur.execute(query)", 0.15),
    ("code", "    return cur.fetchone()", 0.15),
    ("guard", "zero-token-guard found 1 problem:", 0.9),
    ("guard+", "db.py:3  ZTG-PY-001 SQL injection (CWE-89)  use a parameterized query: "
              "execute(sql, params) with placeholders, never string building", 0.1),
    ("claude", "The guard flagged the f-string query as SQL injection, since `name` goes "
               "straight into the SQL text. I'll switch to a placeholder query, which is "
               "still short.", 2.2),
    ("claude", "rewrites db.py", 1.6),
    ("code", "    cur.execute(\"SELECT * FROM users WHERE name = ?\", (name,))", 0.5),
    ("clean", "clean: no output, Claude sees nothing, 0 tokens", 0.9),
    ("gap", "", 1.0),
    ("you", "Add count_users(cur) that returns how many users there are.", 1.0),
    ("claude", "edits db.py", 1.6),
    ("code", "def count_users(cur):", 0.5),
    ("code", "    cur.execute(\"SELECT COUNT(*) FROM users\")", 0.15),
    ("clean", "clean: no output, 0 tokens", 0.9),
]  # fmt: skip

LABELS = {"you": "you", "claude": "claude", "code": "", "guard": "guard", "clean": "guard"}
LABELS |= {"guard+": "", "gap": ""}
COLORS = {
    "label": "#7d8590",
    "you": "#79c0ff",
    "claude": "#d2a8ff",
    "code": "#c9d1d9",
    "guard": "#ff7b72",
    "guard+": "#ff7b72",
    "gap": "#c9d1d9",
    "clean": "#7ee787",
}
CAPTION = "Replay of a real Claude Code session (Haiku) with the zero-token-guard hook"

WIDTH_CHARS = 92  # text after the label column
LABEL_CHARS = 8
CHAR_W, LINE_H, FONT = 8.4, 20, 14
PAD, TOP = 20, 48
HOLD = 5.0  # seconds the finished screen stays before the demo starts again


def lines() -> list[tuple[str, str, str, float]]:
    """(kind, label, text, time it appears) for every drawn line, long lines wrapped."""
    out, now = [], 0.0
    for who, text, wait in SCRIPT:
        now += wait
        prefix = "│ " if who == "code" else ""
        width = WIDTH_CHARS - len(prefix)
        wrapped = [text] if who == "code" else textwrap.wrap(text, width) or [""]
        for i, part in enumerate(wrapped):
            out.append((who, LABELS[who] if i == 0 else "", prefix + part, now))
    return out


def render() -> str:
    drawn = lines()
    total = drawn[-1][3] + HOLD
    width = round(PAD * 2 + (LABEL_CHARS + WIDTH_CHARS) * CHAR_W)
    height = TOP + LINE_H * len(drawn) + 44
    css = [
        f"text{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        f"font-size:{FONT}px;white-space:pre}}",
        ".l{opacity:0}",
        "@media (prefers-reduced-motion:reduce){.l{opacity:1!important;animation:none!important}}",
    ]
    body = []
    for n, (who, label, text, at) in enumerate(drawn):
        start = round(at / total * 100, 2)
        css.append(
            f".l{n}{{animation:k{n} {total:.1f}s linear infinite}}"
            f"@keyframes k{n}{{0%,{start}%{{opacity:0}}{min(start + 0.3, 99):.2f}%,98%"
            f"{{opacity:1}}100%{{opacity:0}}}}"
        )
        y = TOP + LINE_H * (n + 1)
        text_x = PAD + LABEL_CHARS * CHAR_W
        parts = [f'<g class="l l{n}">']
        if label:
            parts.append(f'<text x="{PAD}" y="{y}" fill="{COLORS["label"]}">{label}</text>')
        parts.append(f'<text x="{text_x:.0f}" y="{y}" fill="{COLORS[who]}">{escape(text)}</text>')
        body.append("".join(parts) + "</g>")
    dots = "".join(
        f'<circle cx="{PAD + 8 + i * 20}" cy="20" r="6" fill="{c}"/>'
        for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840"))
    )
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
            '<title id="title">zero-token-guard demo</title>',
            '<desc id="desc">Claude writes an SQL query built with an f-string; the '
            "zero-token-guard hook reports SQL injection; Claude switches to a parameterized "
            "query; the next edits are clean and produce no output.</desc>",
            f"<style>{''.join(css)}</style>",
            f'<rect width="{width}" height="{height}" rx="10" fill="#0d1117"/>',
            dots,
            *body,
            f'<text x="{PAD}" y="{height - 16}" fill="{COLORS["label"]}" '
            f'style="font-size:12px">{escape(CAPTION)}</text>',
            "</svg>",
            "",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    OUTPUT.write_bytes(render().encode("utf-8"))
    print(f"wrote {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
