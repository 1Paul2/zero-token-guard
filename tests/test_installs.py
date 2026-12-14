"""Packages are checked before a command installs them (issue #116)."""

import io
import json
import os
import subprocess
import sys

import pytest

from conftest import FakeOsv, FakeRegistry
from zero_token_guard.config import Config
from zero_token_guard.detectors.packages import osv
from zero_token_guard.detectors.packages import registry as packages
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, main
from zero_token_guard.installs import (
    create_package,
    npm_package,
    packages_to_install,
    python_package,
    split_commands,
)

#: Names that the fake registry of conftest.py does not know, or knows as very new.
MISSING = "flask-secure-sessions-helper"
NEW = "flask-login-manager-plus"


def wanted(command, folder, env=None, powershell=False):
    """`pypi:flask==3.0.0`, `npm:express`: short enough to compare."""
    return [
        f"{w.ecosystem}:{w.name}" + (f"=={w.version}" if w.version else "")
        for w in packages_to_install(command, folder, env or {}, powershell)
    ]


def run_hook(folder, command, tool="Bash", event="PreToolUse", config=None, **extra):
    data = {
        "hook_event_name": event,
        "tool_name": tool,
        "tool_input": {"command": command},
        "cwd": str(folder),
        **extra,
    }
    out = io.BytesIO()
    code = main(stdin=io.BytesIO(json.dumps(data).encode()), stderr=out, config=config)
    return code, out.getvalue().decode("utf-8")


# --- reading the command ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        # every tool
        ("pip install httpx", ["pypi:httpx"]),
        ("pip3 install -U --user httpx rich", ["pypi:httpx", "pypi:rich"]),
        ("python -m pip install httpx", ["pypi:httpx"]),
        ("py -3.12 -m pip install httpx", ["pypi:httpx"]),
        (".venv/bin/pip install httpx", ["pypi:httpx"]),
        ("uv add httpx --dev", ["pypi:httpx"]),
        ("uv pip install httpx", ["pypi:httpx"]),
        ("uv tool install ruff@0.5.0", ["pypi:ruff==0.5.0"]),
        ("uv run --with rich,httpx app.py", ["pypi:rich", "pypi:httpx"]),
        ("uv run pip install httpx", ["pypi:httpx"]),
        ("uvx ruff check .", ["pypi:ruff"]),
        ("uv tool run --from 'ruff==0.5.0' ruff check", ["pypi:ruff==0.5.0"]),
        ("poetry add httpx@^0.27 --group dev", ["pypi:httpx"]),
        ("pipx install black", ["pypi:black"]),
        ("pipx run cowsay moo", ["pypi:cowsay"]),
        ("pipx run --spec black==24.1.0 black .", ["pypi:black==24.1.0"]),
        ("npm install express", ["npm:express"]),
        ("npm i -D jest @types/jest", ["npm:jest", "npm:@types/jest"]),
        ("npm --silent install -g npm@latest", ["npm:npm"]),
        ("pnpm add -w zod", ["npm:zod"]),
        ("pnpm --filter web add zod", ["npm:zod"]),
        ("pnpm dlx create-next-app my-app", ["npm:create-next-app"]),
        ("yarn add zod", ["npm:zod"]),
        ("yarn global add zod", ["npm:zod"]),
        ("yarn workspace web add zod", ["npm:zod"]),
        ("bun add zod", ["npm:zod"]),
        ("bunx cowsay hi", ["npm:cowsay"]),
        ("npx --yes cowsay@1.5.0 hi", ["npm:cowsay==1.5.0"]),
        ("npx -p typescript -p ts-node tsc", ["npm:typescript", "npm:ts-node"]),
        ("npm exec -- cowsay hi", ["npm:cowsay"]),
        ("npm create vite@latest app -- --template react", ["npm:create-vite"]),
        ("npm init @eslint/config", ["npm:@eslint/create-config"]),
        # versions and extras
        ("pip install 'uvicorn[standard]==0.30.1'", ["pypi:uvicorn==0.30.1"]),
        ('pip install "Django_REST.framework>=3,<4"', ["pypi:django-rest-framework"]),
        ("npm i lodash@4.17.15 left-pad@^1", ["npm:lodash==4.17.15", "npm:left-pad"]),
        ("npm i my-lodash@npm:lodash@4.17.15", ["npm:lodash==4.17.15"]),
        # several commands, prefixes and redirections
        ("cd web && npm i zod", ["npm:zod"]),
        ("npm i a1; pip install b1 || pip install b2", ["npm:a1", "pypi:b1", "pypi:b2"]),
        ("mkdir x\ncd x\nnpm i zod", ["npm:zod"]),
        ("npm i \\\n  zod \\\n  ms", ["npm:zod", "npm:ms"]),
        ("DEBUG=1 sudo -E npm i zod", ["npm:zod"]),
        ("timeout 60 pip install httpx", ["pypi:httpx"]),
        ("pip install httpx > log.txt 2>&1", ["pypi:httpx"]),
        ("npm i zod 2>/dev/null | tail -5", ["npm:zod"]),
        ("if ! pip install httpx; then exit 1; fi", ["pypi:httpx"]),
        ("echo $(npm i zod)", ["npm:zod"]),
        ("npm i zod # the validator", ["npm:zod"]),
        ("# don't use yarn\nnpm i zod", ["npm:zod"]),
    ],
)
def test_packages_of_a_command(tmp_path, command, expected):
    assert wanted(command, tmp_path) == expected


@pytest.mark.parametrize(
    "command",
    [
        # nothing from a registry
        "pip install -r requirements.txt",
        "pip install -e .",
        "pip install ./lib ../other dist/app-1.0.whl app-1.0.tar.gz",
        "pip install git+https://github.com/a/b 'b @ https://example.com/b.zip'",
        "npm install",
        "npm ci",
        "npm i ./lib user/repo github:user/repo https://example.com/a.tgz a@file:../a",
        "yarn install",
        "uv sync",
        "poetry install",
        "npx --no-install jest",
        # not a command that installs
        "npm test",
        "npm run add zod",
        "pip list",
        "git commit -m 'pip install nothing'",
        "echo pip install nothing",
        "cat > README.md << 'EOF'\npip install nothing\nEOF",
        "git commit -m \"$(cat <<'EOF'\nDon't run\nnpm i nothing\nEOF\n)\"",
        "grep -rn 'npm install' docs",
        # an unknown option may take the next word
        "pip install --new-option value",
        "npm i --omit dev",
        "poetry add --optional extra",
        # not names
        "npm i $PACKAGE",
        "pip install $(cat names.txt)",
        "npm i 'un closed",
        "",
        None,
        ["npm", "i", "zod"],
    ],
)
def test_commands_without_packages(tmp_path, command):
    assert wanted(command, tmp_path) == []


def test_powershell(tmp_path):
    def read(command):
        return wanted(command, tmp_path, powershell=True)

    assert read(r".\.venv\Scripts\pip.exe install httpx") == ["pypi:httpx"]
    assert read("npm i `\n  zod; if ($?) { pip install rich }") == ["npm:zod", "pypi:rich"]
    assert read("@'\nnpm i nothing\n'@ | Set-Content a.txt") == []
    assert read("$env:PIP_INDEX_URL = 'https://corp.example'; pip install ours") == []


def test_split_commands():
    assert split_commands("a 'b c' && d|e\nf") == [["a", "b c"], ["d"], ["e"], ["f"]]
    with pytest.raises(ValueError):
        split_commands("a 'b")


def test_names():
    assert python_package("ruff.toml") is None and python_package("-x") is None
    assert npm_package("UPPER") is None and npm_package("@scope") is None
    assert create_package("@scope").name == "@scope/create"
    assert create_package("./template") is None and create_package("user/repo") is None


# --- what is never sent ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "pip install --index-url https://corp.example/simple ours",
        "pip install -i https://corp.example/simple ours",
        "pip install --extra-index-url=https://corp.example/simple ours",
        "PIP_INDEX_URL=https://corp.example pip install ours",
        "export PIP_EXTRA_INDEX_URL=https://corp.example && pip install ours",
        "uv add ours --default-index https://corp.example",
        "poetry add ours --source corp",
        "npm i ours --registry https://corp.example",
        "npm_config_registry=https://corp.example npm i ours",
        "cd $SOMEWHERE && npm i ours",
    ],
)
def test_a_private_registry_in_the_command(tmp_path, command):
    assert wanted(command, tmp_path) == []


def test_a_private_registry_in_the_environment(tmp_path):
    corp = "https://corp.example/simple"
    assert wanted("pip install ours", tmp_path, {"PIP_INDEX_URL": corp}) == []
    assert wanted("uv add ours", tmp_path, {"UV_INDEX": corp}) == []
    assert wanted("npm i ours", tmp_path, {"NPM_CONFIG_REGISTRY": corp}) == []
    public = {"PIP_INDEX_URL": "https://pypi.org/simple", "PIP_NO_CACHE_DIR": "1"}
    assert wanted("pip install httpx", tmp_path, public) == ["pypi:httpx"]


@pytest.mark.parametrize(
    ("name", "text", "command"),
    [
        (".npmrc", "registry=https://corp.example/\n", "npm i ours"),
        (".npmrc", "registry = ${REGISTRY}\n", "npm i ours"),
        (".npmrc", "@ours:registry=https://corp.example/\n", "npm i @ours/lib"),
        (".yarnrc", 'registry "https://corp.example/"\n', "yarn add ours"),
        (".yarnrc.yml", 'npmRegistryServer: "https://corp.example"\n', "yarn add ours"),
        (".yarnrc.yml", "npmScopes:\n  ours:\n    npmRegistryServer: x\n", "yarn add @ours/lib"),
        ("bunfig.toml", '[install]\nregistry = "https://corp.example"\n', "bun add ours"),
        ("uv.toml", 'index-url = "https://corp.example"\n', "uv add ours"),
        ("pyproject.toml", '[[tool.uv.index]]\nurl = "https://corp.example"\n', "uv add ours"),
        ("pyproject.toml", '[[tool.poetry.source]]\nname = "corp"\n', "poetry add ours"),
        ("pip.conf", "[global]\nextra-index-url =\n    https://corp.example\n", "pip install ours"),
    ],
)
def test_a_private_registry_in_a_file(tmp_path, name, text, command):
    (tmp_path / name).write_text(text, encoding="utf-8")
    below = tmp_path / "apps" / "web"
    below.mkdir(parents=True)
    assert wanted(command, below) == []  # files of the folders above count


def test_public_settings_change_nothing(tmp_path):
    (tmp_path / ".npmrc").write_text(
        "registry=https://registry.npmjs.org/\n"
        "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"
        "@ours:registry=https://corp.example/\nsave-exact=true\n",
        encoding="utf-8",
    )
    assert wanted("npm i zod @ours/lib @types/node", tmp_path) == ["npm:zod", "npm:@types/node"]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("uv.toml", '[[index]]\nurl = "https://pypi.org/simple"\ndefault = true\n'),
        ("pyproject.toml", '[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n'),
        ("pyproject.toml", '[[tool.poetry.source]]\nname = "p"\nurl = "https://pypi.org/simple"\n'),
    ],
)
def test_an_index_table_that_points_to_pypi(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    assert wanted("pip install httpx", tmp_path) == ["pypi:httpx"]


@pytest.mark.parametrize(
    "text",
    [
        '[[index]]\nurl = "https://pypi.org/simple"\n\n[[index]]\nurl = "https://corp.example"\n',
        "[[index]]\nurl = https://pypi.org/simple\n",  # not TOML: in doubt, private
    ],
)
def test_an_index_table_with_a_private_index(tmp_path, text):
    (tmp_path / "uv.toml").write_text(text, encoding="utf-8")
    assert wanted("pip install ours", tmp_path) == []


def test_the_user_s_own_settings(tmp_path):
    home, work = tmp_path / "home", tmp_path / "work"
    home.mkdir()
    work.mkdir()
    (home / ".npmrc").write_text("registry=https://corp.example/\n", encoding="utf-8")
    (home / ".config" / "pip").mkdir(parents=True)
    (home / ".config" / "pip" / "pip.conf").write_text(
        "[global]\nindex-url = https://corp.example\n", encoding="utf-8"
    )
    assert wanted("npm i ours; pip install ours", work, {"HOME": str(home)}) == []


def test_packages_of_the_same_workspace(tmp_path):
    def put(name, text):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    put("package.json", '{"workspaces": ["packages/*"]}')
    put("packages/ui/package.json", '{"name": "our-ui"}')
    put("pnpm-workspace.yaml", "packages:\n  - 'apps/**'\n  - '!old/*'\n")
    put("apps/web/package.json", '{"name": "our-web"}')
    put("pyproject.toml", '[tool.uv.workspace]\nmembers = ["libs/*"]\n')
    put("libs/core/pyproject.toml", '[project]\nname = "our_core"\n')
    assert wanted("npm i our-ui our-web zod", tmp_path / "apps" / "web") == ["npm:zod"]
    assert wanted("uv add our-core httpx", tmp_path) == ["pypi:httpx"]


def test_a_program_of_the_project_is_not_installed(tmp_path):
    programs = tmp_path / "node_modules" / ".bin"
    programs.mkdir(parents=True)
    (programs / "tsc").write_text("", encoding="utf-8")
    assert wanted("npx tsc --noEmit", tmp_path / "src") == []
    assert wanted("npx -p tsc tsc", tmp_path) == ["npm:tsc"]


# --- the whole hook -------------------------------------------------------------------------------


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_a_package_that_does_not_exist_is_stopped(tmp_path, tool):
    code, message = run_hook(tmp_path, f"cd . && pip install {MISSING}", tool)
    assert code == EXIT_FINDINGS
    assert f"ZTG-PKG-001 Package does not exist: pypi package {MISSING} (CWE-1357)" in message
    assert "did not run" in message and "ztg-ignore: ZTG-PKG-001" in message


def test_the_four_rules(tmp_path, monkeypatch):
    command = f"pip install {MISSING} {NEW} reqeusts && npm i lodash@4.17.15"
    code, message = run_hook(tmp_path, command)
    assert code == EXIT_FINDINGS and message.startswith("zero-token-guard found 4 problems:")
    for number in (1, 2, 3, 4):
        assert f"ZTG-PKG-00{number} " in message


def test_good_packages_are_installed_in_silence(tmp_path):
    assert run_hook(tmp_path, "pip install httpx && npm i zod") == (EXIT_OK, "")
    assert run_hook(tmp_path, "npm test") == (EXIT_OK, "")


def test_the_user_can_accept_a_package(tmp_path):
    assert run_hook(tmp_path, f"pip install {NEW} # ztg-ignore: ZTG-PKG-002") == (EXIT_OK, "")
    assert run_hook(tmp_path, f"pip install {NEW} # ztg-ignore: ZTG-PKG-001")[0] == EXIT_FINDINGS


def test_the_config_turns_the_checks_off(tmp_path):
    off = Config(disabled=frozenset({"packages", "vulnerabilities"}))
    assert run_hook(tmp_path, f"pip install {MISSING}", config=off) == (EXIT_OK, "")
    (tmp_path / ".zero-token-guard.toml").write_text(
        "[detectors]\npackages = false\n", encoding="utf-8"
    )
    assert run_hook(tmp_path, f"pip install {MISSING}") == (EXIT_OK, "")


def test_without_network_everything_runs(tmp_path, monkeypatch):
    class OsvOffline(FakeOsv):
        def query(self, keys):
            super().query(keys)
            return None

    monkeypatch.setattr(packages, "_default_registry", FakeRegistry(default=None))
    monkeypatch.setattr(osv, "_default_database", OsvOffline())
    assert run_hook(tmp_path, "pip install whatever-it-is==1.0 && npm i x") == (EXIT_OK, "")


def test_an_internal_error_never_stops_a_command(tmp_path, monkeypatch):
    def broken(*_args):
        raise RuntimeError("boom")

    monkeypatch.setattr(packages.PackagesDetector, "check", broken)
    code, message = run_hook(tmp_path, f"pip install {MISSING}")
    assert code == EXIT_OK and "internal error" in message


def test_one_command_gets_one_answer(tmp_path):
    """Claude Code starts one process for each `if` filter that matches the command."""
    call = {"session_id": "s", "tool_use_id": "toolu_1"}
    assert run_hook(tmp_path, f"pip install {MISSING}", **call)[0] == EXIT_FINDINGS
    assert run_hook(tmp_path, f"pip install {MISSING}", **call) == (EXIT_OK, "")
    call["tool_use_id"] = "toolu_2"
    assert run_hook(tmp_path, f"pip install {MISSING}", **call)[0] == EXIT_FINDINGS


def test_old_marks_are_deleted(tmp_path):
    from zero_token_guard.session import cache_dir

    call = {"session_id": "s", "tool_use_id": "toolu_1"}
    run_hook(tmp_path, f"pip install {MISSING}", **call)
    (mark,) = (cache_dir() / "calls").iterdir()
    os.utime(mark, (1, 1))
    run_hook(tmp_path, f"pip install {MISSING}", **call | {"tool_use_id": "toolu_2"})
    assert not mark.exists()


def test_other_tools_before_they_run(tmp_path):
    assert run_hook(tmp_path, f"pip install {MISSING}", tool="Write") == (EXIT_OK, "")


def test_the_detectors_are_not_loaded_without_packages():
    code = (
        "import io, json, sys\n"
        "from zero_token_guard.hook import main\n"
        "data = {'hook_event_name': 'PreToolUse', 'tool_name': 'Bash',"
        " 'tool_input': {'command': 'npm test'}}\n"
        "assert main(stdin=io.BytesIO(json.dumps(data).encode())) == 0\n"
        "print('zero_token_guard.detectors' in sys.modules)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "False", done.stderr
