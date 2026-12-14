"""Rules for GitHub Actions workflows (#157)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import SourceFile, WorkflowsDetector

PATH = Path(".github/workflows/ci.yml")
HASH = "0123456789abcdef0123456789abcdef01234567"
HEAD_SHA = "${{ github.event.pull_request.head.sha }}"


def found(text, path=PATH):
    detector = WorkflowsDetector()
    assert detector.handles(path)
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(path, text))]


def job(*steps, on="pull_request", extra=""):
    lines = [f"on: {on}", extra, "jobs:", "  ci:", "    runs-on: ubuntu-latest", "    steps:"]
    for step in steps:
        lines += ["        " + line if n else "      - " + line for n, line in enumerate(step)]
    return "\n".join(line for line in lines if line) + "\n"


def step_line(text, needle):
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


@pytest.mark.parametrize(
    "path",
    [".github/workflows/ci.yml", ".github/workflows/release.yaml", "action.yml", "x/action.yaml"],
)
def test_files_that_are_read(path):
    assert WorkflowsDetector().handles(Path(path))


@pytest.mark.parametrize(
    "path", ["ci.yml", "docker-compose.yml", ".github/dependabot.yml", "workflows/ci.yml"]
)
def test_files_that_are_not_read(path):
    assert not WorkflowsDetector().handles(Path(path))


# --- ZTG-GHA-001 ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "expression",
    [
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.issue.title",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.pull_request.head.ref",
        "github.head_ref",
        "github.event.head_commit.message",
        "github.event.commits[0].author.email",
        "github.event.workflow_run.head_branch",
        "github.event.discussion.body",
    ],
)
def test_untrusted_text_in_run(expression):
    text = job([f'run: echo "${{{{ {expression} }}}}"'])
    assert found(text) == [("ZTG-GHA-001", step_line(text, "run:"))]


def test_untrusted_text_in_a_block_script():
    text = job(
        ["name: Greet", "run: |", '  echo "Thanks"', '  echo "${{ github.event.issue.body }}"']
    )
    assert found(text) == [("ZTG-GHA-001", step_line(text, "issue.body"))]


def test_untrusted_text_in_github_script():
    text = job(
        [
            "uses: actions/github-script@v7",
            "with:",
            "  script: |",
            '    const title = "${{ github.event.issue.title }}";',
        ]
    )
    assert found(text) == [("ZTG-GHA-001", step_line(text, "const title"))]


@pytest.mark.parametrize(
    "step",
    [
        ['run: echo "$TITLE"', "env:", "  TITLE: ${{ github.event.pull_request.title }}"],
        ['run: echo "${{ github.event.pull_request.number }}"'],
        ['run: echo "${{ github.sha }} ${{ github.repository }}"'],
        ["uses: some/action@" + HASH, "with:", "  title: ${{ github.event.issue.title }}"],
        ['if: contains(github.event.pull_request.title, "fix")', "run: echo fix"],
    ],
)
def test_untrusted_text_outside_a_script(step):
    assert found(job(step)) == []


# --- ZTG-GHA-002 ------------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["pull_request_target", "workflow_run", "[pull_request_target]"])
@pytest.mark.parametrize(
    "ref",
    [
        "${{ github.event.pull_request.head.sha }}",
        "${{ github.event.pull_request.head.ref }}",
        "${{ github.head_ref }}",
        "${{ github.event.workflow_run.head_sha }}",
        "refs/pull/${{ github.event.number }}/merge",
    ],
)
def test_checking_out_the_pull_request_with_secrets(event, ref):
    text = job(["uses: actions/checkout@v4", "with:", f"  ref: {ref}"], ["run: npm test"], on=event)
    assert found(text) == [("ZTG-GHA-002", step_line(text, "ref:"))]


def test_checking_out_the_pull_request_with_a_command():
    text = job(
        ["run: gh pr checkout ${{ github.event.pull_request.number }}"], on="pull_request_target"
    )
    assert found(text) == [("ZTG-GHA-002", step_line(text, "gh pr"))]


def test_the_trigger_as_a_map():
    text = (
        "on:\n  pull_request_target:\n    types: [opened]\n"
        + job(
            [
                "uses: actions/checkout@v4",
                "with:",
                "  ref: ${{ github.event.pull_request.head.sha }}",
            ]
        ).split("\n", 1)[1]
    )
    assert [rule for rule, _ in found(text)] == ["ZTG-GHA-002"]


@pytest.mark.parametrize(
    ("event", "step"),
    [
        ("pull_request", ["uses: actions/checkout@v4", "with:", f"  ref: {HEAD_SHA}"]),
        ("pull_request_target", ["uses: actions/checkout@v4"]),
        ("pull_request_target", ["uses: actions/labeler@v5"]),
        ("push", ["run: git checkout ${{ github.sha }}"]),
    ],
)  # fmt: skip
def test_safe_checkouts(event, step):
    assert found(job(step, on=event)) == []


# --- ZTG-GHA-003 ------------------------------------------------------------------------------


def test_every_permission():
    text = job(["run: make"], extra="permissions: write-all")
    assert found(text) == [("ZTG-GHA-003", 2)]
    assert found(job(["run: make"], extra="permissions: read-all")) == []
    assert found(job(["run: make"], extra="permissions:\n  contents: write")) == []


# --- ZTG-GHA-004 and ZTG-GHA-005 ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("uses", "rule"),
    [
        ("someone/thing@main", "ZTG-GHA-004"),
        ("someone/thing@master", "ZTG-GHA-004"),
        ("psf/black@stable", "ZTG-GHA-004"),
        ("someone/thing/sub/dir@dev", "ZTG-GHA-004"),
        ("someone/repo/.github/workflows/build.yml@main", "ZTG-GHA-004"),
        ("someone/thing@v2", "ZTG-GHA-005"),
        ("someone/thing@v2.1.0", "ZTG-GHA-005"),
        ("someone/thing@1.0", "ZTG-GHA-005"),
        ("pypa/gh-action-pypi-publish@release/v1", "ZTG-GHA-005"),
    ],
)
def test_third_party_actions_that_can_change(uses, rule):
    text = job([f"uses: {uses}"])
    assert found(text) == [(rule, step_line(text, "uses:"))]


@pytest.mark.parametrize(
    "uses",
    [
        f"someone/thing@{HASH}",
        f"someone/thing@{HASH} # v2.1.0",
        "actions/checkout@v4",
        "actions/setup-node@main",
        "github/codeql-action/init@v3",
        "./.github/actions/setup",
        "docker://alpine:3.20",
    ],
)
def test_actions_that_are_pinned_or_trusted(uses):
    assert found(job([f"uses: {uses}"])) == []


# --- ZTG-GHA-006 and ZTG-GHA-007 ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("run", "rule"),
    [
        ("echo ${{ secrets.DEPLOY_KEY }}", "ZTG-GHA-006"),
        ('printf "%s" "${{ secrets.DEPLOY_KEY }}"', "ZTG-GHA-006"),
        ('curl -H "Authorization: Bearer ${{ secrets.API_TOKEN }}" https://x', "ZTG-GHA-007"),
        ("docker login -u me -p ${{ secrets.DOCKER_PASSWORD }}", "ZTG-GHA-007"),
    ],
)
def test_secrets_in_commands(run, rule):
    text = job([f"run: {run}"])
    assert found(text) == [(rule, step_line(text, "run:"))]


@pytest.mark.parametrize(
    "run",
    [
        'echo "${{ secrets.DOCKER_PASSWORD }}" | docker login -u me --password-stdin',
        'echo "TOKEN=${{ secrets.API_TOKEN }}" >> $GITHUB_ENV',
        "echo ::add-mask::${{ secrets.API_TOKEN }}",
        'curl -H "Authorization: Bearer $API_TOKEN" https://x',
        "gh release create v1 --repo x  # uses ${{ secrets.GITHUB_TOKEN }} through env",
        "if [[ \"${{ secrets.DOCKER_PASS }}\" == '' ]]; then exit 0; fi",
    ],
)
def test_secrets_kept_out_of_commands(run):
    assert found(job([f"run: {run}"])) == []


def test_a_secret_in_env_is_safe():
    text = job(["run: ./deploy.sh", "env:", "  API_TOKEN: ${{ secrets.API_TOKEN }}"])
    assert found(text) == []


# --- composite actions and broken files ---------------------------------------------------------


def test_a_composite_action():
    text = """name: Greet
runs:
  using: composite
  steps:
    - run: echo "${{ github.event.issue.title }}"
      shell: bash
"""
    assert found(text, Path("action.yml")) == [("ZTG-GHA-001", 5)]


@pytest.mark.parametrize("text", ["", "on:", "jobs: [", "steps:\n- - -\n", "\x00", "{{{"])
def test_broken_workflows(text):
    assert found(text) == []
