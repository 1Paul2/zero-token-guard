"""The small YAML reader of #157 and #158."""

import pytest

from zero_token_guard.detectors.yaml_lines import parse, unquote, without_comment

WORKFLOW = """# CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  test:
    runs-on: ubuntu-latest  # a comment
    steps:
    - uses: actions/checkout@v4
      with: { ref: "${{ github.sha }}", fetch-depth: 0 }
    - name: "Run: tests"
      run: |
        echo "a: b"

        pytest -q
      env:
        TITLE: ${{ github.event.pull_request.title }}
    - run: echo one
"""


def test_keys_lists_and_lines():
    root = parse(WORKFLOW)
    on = root.get("on")
    assert [child.key for child in on.children] == ["push", "pull_request"]
    assert [item.text for item in on.get("push").get("branches").items()] == ["main"]
    test = root.get("jobs").get("test")
    assert test.get("runs-on").text == "ubuntu-latest"
    steps = test.get("steps").items()
    assert len(steps) == 3
    assert steps[0].get("uses").text == "actions/checkout@v4"
    assert steps[0].get("uses").line == 10


def test_one_line_maps():
    root = parse(WORKFLOW)
    options = root.get("jobs").get("test").get("steps").items()[0].get("with")
    assert options.get("ref").text == "${{ github.sha }}"
    assert options.get("fetch-depth").text == "0"
    assert options.get("ref").line == 11


def test_block_texts_keep_their_lines():
    step = parse(WORKFLOW).get("jobs").get("test").get("steps").items()[1]
    assert step.get("name").text == "Run: tests"
    run = step.get("run")
    assert run.text_lines() == [(14, 'echo "a: b"'), (15, ""), (16, "pytest -q")]
    assert step.get("env").get("TITLE").line == 18


def test_a_value_on_several_lines():
    root = parse("run: echo one\n  two\n  three\nnext: 1\n")
    assert root.get("run").text_lines() == [(1, "echo one"), (2, "two"), (3, "three")]
    assert root.get("next").text == "1"


def test_lists_indented_under_their_key():
    root = parse("steps:\n  - run: a\n  - run: b\nafter: 1\n")
    assert [item.get("run").text for item in root.get("steps").items()] == ["a", "b"]
    assert root.get("after").line == 4


def test_several_documents():
    root = parse("kind: Pod\n---\nkind: Service\n")
    assert [child.text for child in root.children] == ["Pod", "Service"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("main  # the default", "main"),
        ('"a # b"', '"a # b"'),
        ("echo '#1'", "echo '#1'"),
        ("url#anchor", "url#anchor"),
    ],
)
def test_comments(value, expected):
    assert without_comment(value) == expected


def test_quotes():
    assert unquote('"on"') == "on"
    assert unquote("'x'") == "x"
    assert unquote("plain") == "plain"


@pytest.mark.parametrize(
    "text",
    ["", ":", "- - -", "{", "key: [a, {b", "\t- x", "!!python/object:os.system ls", "a: |\n"],
)
def test_text_that_is_not_understood_is_skipped(text):
    parse(text)  # no error


def test_tags_are_only_text():
    root = parse("value: !!python/object/apply:os.system ['ls']\n")
    assert root.get("value").text.startswith("!!python")
