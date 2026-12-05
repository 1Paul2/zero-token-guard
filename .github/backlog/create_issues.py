"""Create GitHub milestones, labels and issues from zero-token-guard-issues.md with GitHub CLI.

Run from the repository root after `gh auth login`:
    python .github/backlog/create_issues.py                 # preview only, creates nothing
    python .github/backlog/create_issues.py --create        # creates milestones, labels and issues
    python .github/backlog/create_issues.py --create --force --from 12
                                                            # resume after a failure at item 12

Issue numbers in GitHub match the backlog numbers ONLY if the repository has no
issues or pull requests yet. The script refuses to run on a repository that already
has them (unless --force) and stops at the first error, so numbers never shift silently.
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

MD_FILE = Path(__file__).with_name("zero-token-guard-issues.md")
LABEL_COLORS = {
    "setup": "6f42c1",
    "docs": "0075ca",
    "research": "d4c5f9",
    "core": "b60205",
    "detector": "e99695",
    "enhancement": "a2eeef",
    "config": "c5def5",
    "installer": "fbca04",
    "security": "d93f0b",
    "testing": "0e8a16",
    "release": "5319e7",
    "community": "f9d0c4",
    "good first issue": "7057ff",
}


# Correccion - Poll: blank lines inside an item were dropped, so headings and
# checklists in the issue body ran together; now they are kept (collapsed to one).
def parse(md: str):
    issues, milestone, current = [], "", None
    for line in md.splitlines():
        if line.startswith("## "):
            milestone, current = line[3:].strip(), None
            continue
        m = re.match(r"^(\d+)\.\s+\*\*(.+?)\*\*\s*(.*)$", line)
        if m:
            current = {
                "num": int(m.group(1)),
                "title": m.group(2),
                "labels": re.findall(r"\[([^\]]+)\]", m.group(3)),
                "body": [],
                "milestone": milestone,
            }
            issues.append(current)
        elif current is not None:
            text = line.strip()
            if text or (current["body"] and current["body"][-1]):
                current["body"].append(text)
    for i in issues:
        i["body"] = "\n".join(i["body"]).strip() or i["title"]
    return issues


def check_order(issues):
    nums = [i["num"] for i in issues]
    if nums != list(range(1, len(issues) + 1)):
        sys.exit("Backlog numbers are not 1..N in order. Fix the .md file first.")


# Correccion - Poll: decode gh output as UTF-8 (Windows defaults to cp1252) and
# show a clear message instead of a traceback when gh is not installed.
def gh(*args):
    try:
        return subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError:
        sys.exit(
            "GitHub CLI (gh) not found. Install it from https://cli.github.com "
            "and run `gh auth login`."
        )


# Correccion - Poll: a failed `gh list` used to count as "no items"; now it stops,
# because guessing wrong would create duplicates or shift the issue numbers.
def repo_has_items():
    for kind in ("issue", "pr"):
        r = gh(kind, "list", "--state", "all", "--limit", "1", "--json", "number")
        if r.returncode != 0:
            sys.exit(f"Could not list existing {kind}s: {r.stderr.strip()}")
        if json.loads(r.stdout or "[]"):
            return True
    return False


# Correccion - Poll: errors used to be ignored for every milestone; now only
# existing milestones are skipped and any other error stops the script.
def ensure_milestones(repo, milestones):
    r = gh("api", "--paginate", f"repos/{repo}/milestones?state=all", "--jq", ".[].title")
    if r.returncode != 0:
        sys.exit(f"Could not list milestones: {r.stderr.strip()}")
    existing = set(r.stdout.splitlines())
    for ms in milestones:
        if ms in existing:
            continue
        r = gh("api", f"repos/{repo}/milestones", "-f", f"title={ms}")
        if r.returncode != 0:
            sys.exit(f"Could not create milestone '{ms}': {r.stderr.strip()}")


def ensure_labels(issues):
    for name in sorted({label for i in issues for label in i["labels"]}):
        r = gh("label", "create", name, "--color", LABEL_COLORS.get(name, "ededed"), "--force")
        if r.returncode != 0:
            sys.exit(f"Could not create label '{name}': {r.stderr.strip()}")


def preview(issues, milestones):
    for ms in milestones:
        print(f"\n[{ms}]")
        for i in (x for x in issues if x["milestone"] == ms):
            print(f"  {i['num']:2}. {i['title']}  {i['labels']}")
    print("\nPreview only. Run with --create to create them.")


# Correccion - Poll: it used to warn and keep going on a repo that already had
# issues (duplicating all of them on a second run) and to continue after a failed
# issue (shifting every later number). Now it refuses unless --force and stops at
# the first failure, telling how to resume with --from.
def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--create", action="store_true", help="actually create everything on GitHub"
    )
    parser.add_argument(
        "--force", action="store_true", help="run even if the repo already has issues or PRs"
    )
    parser.add_argument(
        "--from",
        dest="start",
        type=int,
        default=1,
        metavar="N",
        help="start creating issues at backlog item N (to resume after a failure)",
    )
    args = parser.parse_args()

    issues = parse(MD_FILE.read_text(encoding="utf-8"))
    check_order(issues)
    milestones = list(dict.fromkeys(i["milestone"] for i in issues))
    print(f"{len(issues)} issues in {len(milestones)} milestones.")
    if not args.create:
        preview(issues, milestones)
        return

    repo = gh("repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner").stdout.strip()
    if not repo:
        sys.exit("Run this inside the cloned repository after `gh auth login`.")
    if repo_has_items() and not args.force:
        sys.exit(
            "The repo already has issues or PRs: running again would create duplicates and the\n"
            "GitHub numbers would NOT match the backlog. Use --force (and --from N) only if you\n"
            "know what you are doing."
        )

    ensure_milestones(repo, milestones)
    ensure_labels(issues)

    print("\nBacklog -> GitHub")
    for i in (x for x in issues if x["num"] >= args.start):
        cmd = [
            "issue",
            "create",
            "--title",
            i["title"],
            "--body",
            i["body"],
            "--milestone",
            i["milestone"],
        ]
        for label in i["labels"]:
            cmd += ["--label", label]
        r = gh(*cmd)
        if r.returncode != 0:
            print(f"  {i['num']:2} -> FAILED  {i['title']}: {r.stderr.strip()}")
            sys.exit(
                f"\nStopped. Fix the problem and resume with: --create --force --from {i['num']}"
            )
        real = r.stdout.strip().rsplit("/", 1)[-1]
        note = "" if real == str(i["num"]) else "  (number differs!)"
        print(f"  {i['num']:2} -> #{real}  {i['title']}{note}")


if __name__ == "__main__":
    main()
