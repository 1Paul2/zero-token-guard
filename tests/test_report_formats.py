"""`scan --format json|sarif` and `--output` (issue #123)."""

import io
import json

import pytest

from fakes import AWS_SECRET, GITHUB, STRIPE
from zero_token_guard import __version__, cli
from zero_token_guard.findings import Severity
from zero_token_guard.scan import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, run_scan

EVAL = "eval(user_input)\n"
PHONE = 'phone = "+506 8765 4321"\n'  # medium severity
SECRETS = f'token = "{GITHUB}"\nstripe_key = "{STRIPE}"\naws_secret_access_key = "{AWS_SECRET}"\n'


def make(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def scan(root, *paths, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    code = run_scan(list(paths), out=out, err=err, cwd=root, env={}, **kwargs)
    return code, out.getvalue(), err.getvalue()


def test_json(tmp_path):
    make(tmp_path, {"src/app.py": "x = 1\n" + EVAL})
    code, out, err = scan(tmp_path, output_format="json")
    document = json.loads(out)
    assert (code, err) == (EXIT_FINDINGS, "")
    assert document["version"] == 1
    assert document["tool"] == {"name": "zero-token-guard", "version": __version__}
    [finding] = document["findings"]
    assert finding["rule_id"] == "ZTG-PY-002"
    assert finding["file"] == "src/app.py"
    assert finding["line"] == 2
    assert finding["severity"] == "high"
    assert finding["cwe"] == "CWE-95"
    assert finding["owasp"] == "A05"
    assert finding["help_url"].startswith("https://cheatsheetseries.owasp.org/")
    assert finding["fix_hint"]
    assert finding["fingerprint"]


def test_sarif(tmp_path):
    make(tmp_path, {"src/my app.py": EVAL + EVAL})
    code, out, _ = scan(tmp_path, output_format="sarif")
    log = json.loads(out)
    assert code == EXIT_FINDINGS
    assert log["version"] == "2.1.0"
    [run] = log["runs"]
    driver = run["tool"]["driver"]
    assert (driver["name"], driver["version"]) == ("zero-token-guard", __version__)
    [rule] = driver["rules"]
    assert rule["id"] == "ZTG-PY-002"
    assert rule["defaultConfiguration"] == {"level": "error"}
    assert "external/cwe/cwe-95" in rule["properties"]["tags"]
    assert rule["properties"]["security-severity"] == "8.0"
    assert rule["helpUri"].startswith("https://cheatsheetseries.owasp.org/")
    assert [result["ruleIndex"] for result in run["results"]] == [0, 0]
    location = run["results"][1]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": "src/my%20app.py", "uriBaseId": "%SRCROOT%"}
    assert location["region"] == {"startLine": 2}
    assert run["originalUriBaseIds"]["%SRCROOT%"]["uri"].endswith("/")
    assert run["results"][0]["partialFingerprints"]["zeroTokenGuard/v1"]


def test_severities_in_sarif(tmp_path):
    make(tmp_path, {"app.py": PHONE})
    _, out, _ = scan(tmp_path, output_format="sarif", min_severity=None)
    assert json.loads(out)["runs"][0]["results"] == []  # medium is below the default
    _, out, _ = scan(tmp_path, output_format="sarif", min_severity=Severity.MEDIUM)
    [result] = json.loads(out)["runs"][0]["results"]
    assert result["level"] == "warning"


@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
def test_exit_codes_are_the_same_in_every_format(tmp_path, output_format):
    make(tmp_path, {"clean.py": "print('hi')\n", "bad.py": EVAL})
    assert scan(tmp_path, "clean.py", output_format=output_format)[0] == EXIT_CLEAN
    assert scan(tmp_path, "bad.py", output_format=output_format)[0] == EXIT_FINDINGS
    assert scan(tmp_path, "missing.py", output_format=output_format)[0] == EXIT_ERROR


@pytest.mark.parametrize("output_format", ["json", "sarif"])
def test_a_clean_scan_is_still_a_document(tmp_path, output_format):
    make(tmp_path, {"app.py": "print('hi')\n"})
    code, out, _ = scan(tmp_path, output_format=output_format)
    document = json.loads(out)
    assert code == EXIT_CLEAN
    assert document.get("findings", document.get("runs", [{}])[0].get("results")) == []


@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
def test_no_format_contains_a_complete_secret(tmp_path, output_format):
    make(tmp_path, {"settings.py": SECRETS})
    code, out, _ = scan(tmp_path, output_format=output_format)
    assert code == EXIT_FINDINGS
    assert out.count("ZTG-SEC") >= 3
    for secret in (GITHUB, STRIPE, AWS_SECRET):
        assert secret not in out
        assert secret[:12] not in out


@pytest.mark.parametrize("output_format", ["text", "json", "sarif"])
def test_output_file(tmp_path, output_format):
    make(tmp_path, {"app.py": EVAL})
    code, out, err = scan(tmp_path, output_format=output_format, output=tmp_path / "report.out")
    assert (code, out, err) == (EXIT_FINDINGS, "", "")
    assert "ZTG-PY-002" in (tmp_path / "report.out").read_text(encoding="utf-8")


def test_an_output_file_that_cannot_be_written(tmp_path):
    make(tmp_path, {"app.py": EVAL})
    code, _, err = scan(tmp_path, output_format="json", output=tmp_path / "missing" / "a.json")
    assert code == EXIT_ERROR
    assert "cannot write the report" in err


def test_cli_format_and_output(tmp_path, monkeypatch, capsys):
    make(tmp_path, {"app.py": EVAL})
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scan", "--format", "sarif", "--output", "out.sarif"]) == EXIT_FINDINGS
    assert capsys.readouterr().out == ""
    log = json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8"))
    assert log["runs"][0]["results"][0]["ruleId"] == "ZTG-PY-002"
    with pytest.raises(SystemExit):
        cli.main(["scan", "--format", "xml"])
