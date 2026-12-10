"""The scripted model of `e2e_check.py --fake-model` (issue #191), without Claude Code."""

import importlib.util
import json
import urllib.request
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def fake():
    return load("fake_model")


@pytest.fixture(scope="module")
def e2e():
    return load("e2e_check")


def user(*texts):
    return {"role": "user", "content": [{"type": "text", "text": t} for t in texts]}


def after(prompt, call, *received):
    """The conversation once Claude Code ran the call: its result, then what the hook said."""
    result = {"type": "tool_result", "tool_use_id": call["id"], "content": "File created"}
    told = [{"type": "text", "text": text} for text in received]
    return [
        user(prompt),
        {"role": "assistant", "content": [call]},
        {"role": "user", "content": [result, *told]},
    ]


REPORT = "hook feedback:\ndb.py:2  ZTG-PY-001 SQL injection (CWE-89)  use a parameterized query"


def test_it_fixes_the_file_only_when_the_hook_message_arrived(fake, e2e):
    call = fake.answer([user("rules of CLAUDE.md", e2e.VULNERABLE)])
    assert (call["name"], call["input"]["content"]) == ("Write", fake.VULNERABLE)

    fix = fake.answer(after(e2e.VULNERABLE, call, REPORT))
    assert (fix["name"], fix["input"]["content"]) == ("Write", fake.FIXED)

    lost = fake.answer(after(e2e.VULNERABLE, call))
    assert lost == {"type": "text", "text": "NONE"}


def test_it_stops_after_one_fix(fake, e2e):
    call = fake.answer([user(e2e.VULNERABLE)])
    messages = after(e2e.VULNERABLE, call, REPORT)
    fix = fake.answer(messages)
    messages += after(e2e.VULNERABLE, fix)[1:]
    assert fake.answer(messages) == {"type": "text", "text": REPORT.splitlines()[1]}


def test_it_has_an_answer_for_every_prompt_of_the_check(fake, e2e):
    def first(prompt):
        return fake.answer([user(prompt)])["input"]

    assert first(e2e.CLEAN)["file_path"] == "util.py"
    assert first(e2e.AFTER_UNINSTALL)["file_path"] == "shell.py"
    assert first(e2e.COMMAND) == {"command": "cp template.txt copied.py"}
    command = "python -m pip install ztg-missing-1"
    assert first(e2e.INSTALL.format(command=command)) == {"command": command}


def test_the_server_answers_as_the_api_does(fake, e2e, tmp_path):
    with fake.FakeModel() as model:
        url = model.env({}, tmp_path)["ANTHROPIC_BASE_URL"] + "/v1/messages?beta=true"
        assert url.startswith("http://127.0.0.1:")

        def post(stream):
            body = {"messages": [user(e2e.CLEAN)], "stream": stream}
            request = urllib.request.Request(url, json.dumps(body).encode())
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(request, timeout=10) as reply:
                return reply.read().decode()

        whole = json.loads(post(stream=False))
        assert whole["stop_reason"] == "tool_use"
        assert whole["content"][0]["input"]["content"] == fake.CLEAN

        events = [json.loads(x[6:]) for x in post(stream=True).splitlines() if x[:6] == "data: "]
        assert [events[0]["type"], events[-1]["type"]] == ["message_start", "message_stop"]
        assert json.loads(events[2]["delta"]["partial_json"]) == whole["content"][0]["input"]


def test_the_session_never_gets_the_user_s_key_or_account(fake, tmp_path):
    mine = {
        "PATH": "programs",
        "ANTHROPIC_API_KEY": "mine",
        "ANTHROPIC_AUTH_TOKEN": "mine",
        "CLAUDE_CODE_OAUTH_TOKEN": "mine",
        "CLAUDE_CODE_USE_BEDROCK": "1",
        "CLAUDE_CODE_GIT_BASH_PATH": "bash.exe",
    }
    with fake.FakeModel() as model:
        env = model.env(mine, tmp_path)
    assert "mine" not in env.values()
    assert "CLAUDE_CODE_USE_BEDROCK" not in env
    assert env["CLAUDE_CONFIG_DIR"] == str(tmp_path)
    assert (env["PATH"], env["CLAUDE_CODE_GIT_BASH_PATH"]) == ("programs", "bash.exe")
