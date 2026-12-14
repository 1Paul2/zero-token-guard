"""Rules for the security rules of Firebase (#160)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import FirebaseDetector, SourceFile
from zero_token_guard.detectors.firebase import _allows


def found(text, name="firestore.rules"):
    detector = FirebaseDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


def firestore(body, path="/{document=**}"):
    return (
        "rules_version = '2';\n"
        "service cloud.firestore {\n"
        "  match /databases/{database}/documents {\n"
        f"    match {path} {{\n"
        f"      {body}\n"
        "    }\n"
        "  }\n"
        "}\n"
    )


def storage(body, path="/{allPaths=**}"):
    return (
        "rules_version = '2';\n"
        "service firebase.storage {\n"
        "  match /b/{bucket}/o {\n"
        f"    match {path} {{\n"
        f"      {body}\n"
        "    }\n"
        "  }\n"
        "}\n"
    )


@pytest.mark.parametrize(
    "name", ["firestore.rules", "storage.rules", "database.rules.json", "app/firestore.dev.rules"]
)
def test_rules_files(name):
    assert FirebaseDetector().handles(Path(name))


@pytest.mark.parametrize("name", ["rules.json", "firebase.json", "firestore.rules.ts"])
def test_other_files(name):
    assert not FirebaseDetector().handles(Path(name))


def test_a_rules_file_of_another_tool_is_not_read():
    assert found("allow read, write: if true;\n", "lint.rules") == []


# --- ZTG-FB-001 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "allow read, write: if true;",
        "allow read, write;",
        "allow read: if true;",
        "allow write: if (true);",
        "allow get, list: if true",
    ],
)
def test_whole_database_open(body):
    assert found(firestore(body)) == [("ZTG-FB-001", 5)]


@pytest.mark.parametrize(
    "body", ["allow write: if true;", "allow create;", "allow update, delete: if true;"]
)
def test_anyone_changes_a_collection(body):
    assert found(firestore(body, "/posts/{post}")) == [("ZTG-FB-001", 5)]


@pytest.mark.parametrize(
    "body",
    [
        "allow read: if true;",  # public posts
        "allow read;",
        "allow write: if false;",
        "allow write: if request.auth.uid == post;",
        "allow write: if request.auth != null && request.auth.uid == resource.data.owner;",
    ],
)
def test_collection_rules_that_are_not_open(body):
    assert found(firestore(body, "/posts/{post}")) == []


def test_the_message_names_the_actions():
    text = firestore("allow read, write: if true;")
    (finding,) = FirebaseDetector().scan(SourceFile(Path("firestore.rules"), text))
    assert finding.message.endswith("allow read, write on the whole database")


def test_comments_are_skipped():
    text = firestore("// allow read, write: if true;\n      /* allow write; */")
    assert found(text) == []


def test_storage_open_to_changes():
    assert found(storage("allow read, write: if true;"), "storage.rules") == [("ZTG-FB-001", 5)]


def test_storage_public_reads_are_not_reported():
    assert found(storage("allow read;"), "storage.rules") == []


# --- ZTG-FB-002 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "condition",
    [
        "request.time < timestamp.date(2026, 1, 31)",
        "(request.time < timestamp.date(2026, 1, 31))",
        "request.time<timestamp.value(1735689600000)",
    ],
)
def test_test_mode(condition):
    assert found(firestore(f"allow read, write: if {condition};")) == [("ZTG-FB-002", 5)]


def test_test_mode_with_a_user_check_is_not_reported():
    body = (
        "allow read, write: if request.auth != null && request.time < timestamp.date(2026, 1, 31);"
    )
    assert found(firestore(body)) == []


# --- ZTG-FB-003 -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "condition", ["request.auth != null", "request.auth.uid != null", "null != request.auth"]
)
def test_any_user_changes_everything(condition):
    assert found(firestore(f"allow read, write: if {condition};")) == [("ZTG-FB-003", 5)]


def test_any_user_reads_everything_is_not_reported():
    assert found(firestore("allow read: if request.auth != null;")) == []


def test_any_user_changes_one_collection_is_not_reported():
    assert found(firestore("allow write: if request.auth != null;", "/posts/{post}")) == []


def test_any_user_changes_every_file():
    text = storage("allow write: if request.auth != null;")
    assert found(text, "storage.rules") == [("ZTG-FB-003", 5)]


# --- rules files ------------------------------------------------------------------------------


def test_nested_matches_and_functions():
    text = (
        "service cloud.firestore {\n"
        "  match /databases/{database}/documents {\n"
        "    function isOwner(uid) { return request.auth.uid == uid; }\n"
        "    match /users/{uid} {\n"
        "      allow read, update: if isOwner(uid);\n"
        "      match /{rest=**} {\n"
        "        allow read: if true;\n"
        "      }\n"
        "    }\n"
        "    match /{document=**} {\n"
        "      allow read: if request.auth.token.admin == true\n"
        "        && request.auth.uid != 'a}b';\n"
        "    }\n"
        "  }\n"
        "}\n"
    )
    allows = list(_allows(text))
    assert [(a.line, a.whole_database) for a in allows] == [(5, False), (7, False), (11, True)]
    assert allows[2].condition.startswith("request.auth.token.admin == true")
    assert found(text) == []


# --- database.rules.json ----------------------------------------------------------------------


def test_realtime_database_open():
    text = '{\n  "rules": {\n    ".read": true,\n    ".write": true\n  }\n}\n'
    assert found(text, "database.rules.json") == [("ZTG-FB-001", 3), ("ZTG-FB-001", 4)]


def test_realtime_database_rules():
    text = (
        "{\n"
        "  // comments are allowed in these files\n"
        '  "rules": {\n'
        '    ".read": "auth != null",\n'
        '    "posts": {".read": true, ".write": "auth != null"},\n'
        '    "votes": {".write": "true"},\n'
        '    "users": {"$uid": {".write": "$uid === auth.uid"}}\n'
        "  }\n"
        "}\n"
    )
    assert found(text, "database.rules.json") == [("ZTG-FB-001", 6)]


def test_realtime_database_test_mode():
    until = '"now < 1767225600000"'
    text = f'{{\n  "rules": {{\n    ".read": {until},\n    ".write": {until}\n  }}\n}}\n'
    assert found(text, "database.rules.json") == [("ZTG-FB-002", 3), ("ZTG-FB-002", 4)]


def test_realtime_database_any_user_writes_everything():
    text = '{\n  "rules": {\n    ".read": "auth != null",\n    ".write": "auth != null"\n  }\n}\n'
    assert found(text, "database.rules.json") == [("ZTG-FB-003", 4)]
