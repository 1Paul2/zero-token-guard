"""The README demo (issue #40) is drawn by scripts/make_demo.py and must stay in step with it."""

import importlib.util
import xml.dom.minidom
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "docs" / "demo.svg"


def load_script():
    spec = importlib.util.spec_from_file_location("make_demo", ROOT / "scripts" / "make_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_is_up_to_date():
    assert SVG.read_text(encoding="utf-8") == load_script().render(), (
        "docs/demo.svg is out of date: run python scripts/make_demo.py"
    )


def test_demo_is_valid_small_and_accessible():
    document = xml.dom.minidom.parse(str(SVG))
    svg = document.documentElement
    assert svg.getAttribute("role") == "img"
    assert document.getElementsByTagName("title") and document.getElementsByTagName("desc")
    assert SVG.stat().st_size < 50_000
    assert "prefers-reduced-motion" in SVG.read_text(encoding="utf-8")


def test_demo_shows_the_real_hook_message():
    text = SVG.read_text(encoding="utf-8")
    assert "db.py:3  ZTG-PY-001 SQL injection (CWE-89)" in text
    assert text.count("0 tokens") == 2


def test_both_readmes_show_it_at_the_top():
    for name in ("README.md", "README.es.md"):
        top = (ROOT / name).read_text(encoding="utf-8").split("\n## ")[0]
        assert "](docs/demo.svg)" in top
