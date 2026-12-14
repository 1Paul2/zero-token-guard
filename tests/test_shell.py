"""Rules for shell and PowerShell scripts (#162)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import ShellDetector, SourceFile
from zero_token_guard.detectors.shell import commands


def found(text, name="install.sh"):
    detector = ShellDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


def script(*lines):
    return "#!/bin/bash\nset -euo pipefail\n" + "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    "name", ["install.sh", "run.bash", "setup.zsh", "build.ps1", "Tools.psm1", "deploy"]
)
def test_script_names(name):
    assert ShellDetector().handles(Path(name))


@pytest.mark.parametrize("name", ["notes.txt", "app.py", "Makefile.am"])
def test_other_names(name):
    assert not ShellDetector().handles(Path(name))


def test_a_file_without_extension_needs_a_shebang():
    text = "curl http://example.com/setup.sh | sudo bash\n"
    assert found(text, "deploy") == []
    assert found("#!/usr/bin/env sh\n" + text, "deploy") == [("ZTG-SH-001", 2)]


# --- ZTG-SH-001, ZTG-SH-002 -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "curl -s http://example.com/setup.sh | sudo bash",
        "wget -qO- http://example.com/x.sh | sh",
        "curl -fsSL http://example.com/x.sh -o x.sh && bash x.sh",
        'bash -c "$(curl -fsSL http://example.com/x.sh)"',
        "curl -s http://example.com/setup.sh \\\n  | sudo -E bash -",
    ],
)
def test_plain_http_download_run(command):
    assert found(script(command)) == [("ZTG-SH-001", 3)]


@pytest.mark.parametrize(
    "command",
    [
        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y",
        "curl -LsSf https://astral.sh/uv/install.sh | sh",
        "irm https://get.scoop.sh | iex",
        "curl -sSL https://install.python-poetry.org | python3 -",
        "curl -fsSL $INSTALLER_URL | bash",
    ],
)
def test_https_download_run(command):
    assert found(script(command)) == [("ZTG-SH-002", 3)]


@pytest.mark.parametrize(
    "command",
    [
        "curl -fsSLo app.tgz https://example.com/app.tgz && tar xzf app.tgz",
        "curl -fsSL https://example.com/key.gpg | gpg --dearmor -o /usr/share/keyrings/x.gpg",
        "curl -s https://www.perl.org/get.html | perl -wlne 'print $1 if /perl-([\\d.]+)/'",
        "curl -sL https://example.com/data.json | python3 -c 'import json, sys'",
        "curl -L https://example.com/index | zsh-pip-clean-packages",
        "# curl http://example.com/setup.sh | sudo bash",
        ":   curl -sL https://example.com/install | bash",
        "echo 'curl http://example.com/setup.sh | sudo bash'",
    ],
)
def test_downloads_that_are_not_run(command):
    assert found(script(command)) == []


def test_heredoc_text_is_not_run():
    text = script("cat <<'EOF' > README", "curl http://example.com/x.sh | sh", "EOF", "echo ok")
    assert found(text) == []


def test_heredoc_given_to_a_shell_is_read():
    text = script("bash <<EOF", "curl http://example.com/x.sh | sh", "EOF")
    assert found(text) == [("ZTG-SH-001", 4)]


# --- ZTG-SH-003 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        'eval "$1"',
        "eval $@",
        'eval "${1}"',
        'if [ -n "$1" ]; then eval "$*"; fi',
        "Invoke-Expression $command",
        "iex $args[0]",
        'Invoke-Expression -Command "$UserInput"',
    ],
)
def test_arguments_run_as_code(command):
    assert found(script(command)) == [("ZTG-SH-003", 3)]


@pytest.mark.parametrize(
    "command",
    [
        'eval "$(ssh-agent -s)"',
        'eval "$(pyenv init -)"',
        'eval "function $1 { $2 }"',
        'eval "function bundled_$cmd () { run \\"$cmd\\" \\"\\$@\\"; }"',
        'eval set -- $(escape "${EXEC}") $(quote "$@")',
        'Invoke-Expression "Get-ChildItem"',
        "echo eval $1",
    ],
)
def test_eval_that_is_not_reported(command):
    assert found(script(command)) == []


# --- ZTG-SH-004 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "chmod 777 /var/www",
        "chmod -R 777 uploads",
        "chmod 0666 db.sqlite",
        "chmod a+rwx run",
        "chmod o+w log",
    ],
)
def test_world_writable(command):
    assert found(script(command)) == [("ZTG-SH-004", 3)]


def test_the_message_names_the_mode():
    findings = ShellDetector().scan(SourceFile(Path("x.sh"), script("chmod -R 777 uploads")))
    assert findings[0].message.endswith("chmod 777")


@pytest.mark.parametrize(
    "command",
    [
        "chmod 755 run.sh",
        "chmod +x run.sh",
        "chmod 1777 /tmp/shared",
        "chmod 600 key",
        "chmod u+w f",
    ],
)
def test_modes_that_are_not_reported(command):
    assert found(script(command)) == []


# --- ZTG-SH-005 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "curl -k https://api.example.com/data",
        "curl -sSkL https://api.example.com/data",
        "curl --insecure https://api.example.com/data",
        "wget --no-check-certificate https://example.com/app.tgz",
        "Invoke-WebRequest https://example.com/app.zip -SkipCertificateCheck",
        "[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}",
        "git -c http.sslVerify=false clone https://git.example.com/repo.git",
        "git config --global http.sslVerify false",
        "export NODE_TLS_REJECT_UNAUTHORIZED=0",
        "GIT_SSL_NO_VERIFY=true git pull",
        "npm config set strict-ssl false",
    ],
)
def test_certificate_check_off(command):
    assert found(script(command)) == [("ZTG-SH-005", 3)]


@pytest.mark.parametrize(
    "command",
    [
        "curl -k https://localhost:8443/health",
        "curl -sk https://127.0.0.1/status",
        "curl --cacert ca.pem https://api.example.com",
        "curl -K config.txt https://api.example.com",
        "curl -sSL https://api.example.com -o key.pem",
    ],
)
def test_certificate_check_kept(command):
    assert found(script(command)) == []


# --- commands ---------------------------------------------------------------------------------


def test_commands_join_lines_and_drop_comments():
    text = (
        "#!/bin/sh\n"
        "echo 'a # not a comment' # a comment\n"
        "curl -fsSL https://x.example \\\n"
        "  -o x.sh\n"
        'echo $((1<<4)); cat <<< "$x"\n'
        "Write-Host `\n"
        "  done\n"
    )
    assert list(commands(text)) == [
        (2, "echo 'a # not a comment' "),
        (3, "curl -fsSL https://x.example    -o x.sh"),
        (5, 'echo $((1<<4)); cat <<< "$x"'),
        (6, "Write-Host    done"),
    ]
