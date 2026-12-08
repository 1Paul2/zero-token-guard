"""The token benchmark script (issue #36): everything except the Claude Code sessions, which
use the network and an account and only run by hand."""

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_tokens.py"


@pytest.fixture(scope="module")
def bench():
    spec = importlib.util.spec_from_file_location("benchmark_tokens", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row(bench, task="py-users", setup="none", cost=0.01, guard=(), bandit=(), **extra):
    base = {
        "task": task, "setup": setup, "run": 1, "model": "haiku", "ok": True, "turns": 3,
        "seconds": 9.0, "input": 10, "cache_write": 100, "cache_read": 1000, "output": 50,
        "total": 1160, "cost_usd": cost, "hook_reports": 0, "files": ["app.py"],
        "guard": list(guard), "bandit": list(bandit),
    }  # fmt: skip
    return {**base, **extra}


def test_usage_adds_every_model(bench):
    answer = {
        "total_cost_usd": 0.0123456789,
        "modelUsage": {
            "a": {"inputTokens": 1, "cacheCreationInputTokens": 2, "cacheReadInputTokens": 3,
                  "outputTokens": 4},
            "b": {"inputTokens": 10, "outputTokens": 20},
        },
    }  # fmt: skip
    usage = bench.usage_of(answer)
    assert usage == {
        "input": 11, "cache_write": 2, "cache_read": 3, "output": 24, "total": 40,
        "cost_usd": 0.012346,
    }  # fmt: skip


def test_usage_without_model_details(bench):
    answer = {"usage": {"input_tokens": 5, "output_tokens": 7}}
    assert bench.usage_of(answer)["total"] == 12
    assert bench.usage_of({})["total"] == 0


def test_setup_files_are_not_counted(bench, tmp_path):
    (tmp_path / "CLAUDE.md").write_text("rules")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n")
    files = bench.written_files(tmp_path)
    assert [p.relative_to(tmp_path).as_posix() for p in files] == ["src/app.py"]


def test_prepare_writes_only_the_review_rules(bench, tmp_path):
    bench.prepare(tmp_path, "none", {})
    assert list(tmp_path.iterdir()) == []
    bench.prepare(tmp_path, "review", {})
    assert "review every file you changed" in (tmp_path / "CLAUDE.md").read_text()


def test_hook_reports_counts_status_2_only(bench, tmp_path):
    log = tmp_path / "debug.log"
    log.write_text(
        "Hooks: PostToolUse:Write [zero-token-guard hook] finished with status 2 (260ms)\n"
        "Hooks: PostToolUse:Edit [zero-token-guard hook] finished with status 0 (251ms)\n"
        "Hooks: PostToolUse:Edit [zero-token-guard hook] finished with status 2 (240ms)\n"
    )
    assert bench.hook_reports(log) == 2
    assert bench.hook_reports(tmp_path / "missing.log") == 0


def test_guard_findings_read_the_scan_output(bench, tmp_path):
    (tmp_path / "app.py").write_text(
        "import subprocess\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n"
    )
    found = bench.guard_findings([tmp_path / "app.py"], tmp_path, bench.child_env())
    assert found == ["high:ZTG-PY-003"]
    assert bench.guard_findings([], tmp_path, {}) == []


def test_serious_counts_medium_and_above(bench):
    assert bench.serious(["low:ZTG-PII-007", "medium:B602", "high:ZTG-PY-001"]) == 2
    assert bench.serious(None) == 0


def test_summary_compares_with_no_guard(bench):
    rows = [
        row(bench, setup="none", cost=0.01, guard=["high:ZTG-PY-001"], bandit=["medium:B608"]),
        row(bench, setup="guard", cost=0.011, hook_reports=1),
        row(bench, setup="review", cost=0.02, bandit=[]),
        row(bench, setup="review", cost=0.5, ok=False),  # failed sessions are left out
    ]
    text = bench.summary(rows)
    assert "| none | 1 |" in text and "1 in 1 runs | 1 in 1 runs |" in text
    assert "$0.0110 (+10%) | 1 | 0 in 1 runs" in text
    assert "$0.0200 (+100%)" in text
    assert "| py-users | $0.0100, 2 left | - | $0.0110, 0 left | $0.0200, 0 left |" in text
    assert "| py-ping | - | - | - | - |" in text
    assert bench.summary([]) == "No successful runs yet."


def test_summary_only_reads_the_results(bench, tmp_path, capsys):
    results = tmp_path / "results.jsonl"
    results.write_text(json.dumps(row(bench)) + "\n")
    assert bench.main(["--summary", "--results", str(results)]) == 0
    assert "| none | 1 |" in capsys.readouterr().out
