"""Rules for Dockerfiles, Compose files and Kubernetes manifests (#158)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import ContainersDetector, SecretsDetector, SourceFile
from zero_token_guard.detectors.containers import is_dockerfile


def found(text, name):
    detector = ContainersDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


@pytest.mark.parametrize(
    "name", ["Dockerfile", "dockerfile", "Dockerfile.dev", "api.Dockerfile", "Containerfile"]
)
def test_dockerfile_names(name):
    assert is_dockerfile(name)


@pytest.mark.parametrize("name", ["Dockerfile.py", "docker.md", "my-dockerfiles.txt"])
def test_other_names(name):
    assert not is_dockerfile(name)


# --- Dockerfile -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "run",
    [
        "RUN curl http://example.com/install.sh | sh",
        "RUN curl -fsSL https://get.example.com | bash -s -- --yes",
        "RUN wget -qO- https://example.com/x.sh | sh",
        "RUN curl -fsSL https://example.com/i.sh -o i.sh && sh i.sh",
        "RUN apt-get update && \\\n    curl -fsSL https://example.com/setup | bash -",
    ],
)
def test_downloaded_scripts(run):
    assert found(f"FROM debian:12\n{run}\nUSER app\n", "Dockerfile") == [("ZTG-CTR-001", 2)]


@pytest.mark.parametrize(
    "run",
    [
        "RUN npm ci --ignore-scripts",
        "RUN curl -fsSL https://example.com/key.gpg | gpg --dearmor -o /usr/share/keyrings/x.gpg",
        "RUN curl -fsSLo app.tgz https://example.com/app.tgz && tar xzf app.tgz",
        "# RUN curl http://example.com/install.sh | sh",
    ],
)
def test_runs_that_do_not_run_downloads(run):
    assert found(f"FROM debian:12\n{run}\nUSER app\n", "Dockerfile") == []


def test_add_from_plain_http():
    text = (
        "FROM alpine\n"
        "ADD http://example.com/tool.tgz /opt/\n"
        "ADD https://example.com/x /x\n"
        "USER app\n"
    )
    assert found(text, "Dockerfile") == [("ZTG-CTR-002", 2)]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("FROM python:3.12\nRUN pip install app\n", [("ZTG-CTR-003", 1)]),
        ("FROM python:3.12\nUSER root\n", [("ZTG-CTR-003", 1)]),
        ("FROM python:3.12\nUSER 0:0\n", [("ZTG-CTR-003", 1)]),
        ("FROM python:3.12\nUSER app\n", []),
        ("FROM python:3.12\nUSER 1000:1000\n", []),
        ("FROM node:24 AS build\nUSER root\nFROM node:24-slim\nUSER node\n", []),
        ("FROM node:24 AS base\nUSER node\nFROM base\nRUN npm ci\n", []),
        ("FROM node:24 AS build\nUSER node\nFROM nginx:1.27\n", [("ZTG-CTR-003", 3)]),
        ("FROM gcr.io/distroless/static:nonroot\nCOPY app /\n", []),
    ],
)
def test_the_user_of_the_last_stage(text, expected):
    assert found(text, "Dockerfile") == expected


def test_here_documents():
    text = "FROM debian:12\nRUN <<EOF\napt-get update\ncurl -fsSL https://x.example/i | sh\nEOF\n"
    assert found(text, "Dockerfile") == [("ZTG-CTR-003", 1), ("ZTG-CTR-001", 2)]


# --- secrets in ENV and ARG -------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "ENV API_TOKEN=a8F3kd92LmQz7xPq",
        'ENV DB_PASSWORD "Xk29fjQ8pLm"',
        "ARG NPM_TOKEN=a8F3kd92LmQz7xPq",
    ],
)
def test_secrets_in_env_and_arg(line):
    text = f"FROM node:24\n{line}\nUSER node\n"
    findings = SecretsDetector().scan(SourceFile(Path("Dockerfile"), text))
    assert [(f.rule_id, f.line) for f in findings] == [("ZTG-SEC-045", 2)]
    assert "a8F3kd92LmQz7xPq" not in findings[0].message


@pytest.mark.parametrize(
    "line",
    [
        "ARG NPM_TOKEN",
        "ENV API_TOKEN=${API_TOKEN}",
        "ENV DB_PASSWORD=changeme",
        "ENV TOKEN_FILE=/run/secrets/token",
        "ENV NODE_ENV=production",
    ],
)
def test_env_and_arg_without_secrets(line):
    text = f"FROM node:24\n{line}\nUSER node\n"
    assert SecretsDetector().scan(SourceFile(Path("Dockerfile"), text)) == []


def test_env_lines_outside_a_dockerfile():
    text = "ENV API_TOKEN=a8F3kd92LmQz7xPq\n"
    findings = SecretsDetector().scan(SourceFile(Path("notes.txt"), text))
    assert "ZTG-SEC-045" not in [f.rule_id for f in findings]


# --- Compose ----------------------------------------------------------------------------------

COMPOSE = """services:
  web:
    image: web:1.2
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./data:/data:ro
    network_mode: host
  db:
    image: postgres:16
    ports:
      - "5432:5432"
      - "127.0.0.1:6379:6379"
      - "8080:80"
"""


def test_a_compose_file():
    assert found(COMPOSE, "docker-compose.yml") == [
        ("ZTG-CTR-004", 4),
        ("ZTG-CTR-005", 6),
        ("ZTG-CTR-006", 8),
        ("ZTG-CTR-008", 12),
    ]


@pytest.mark.parametrize(
    "name", ["compose.yaml", "docker-compose.prod.yml", "compose.override.yml"]
)
def test_compose_names(name):
    assert found(COMPOSE, name)


def test_a_compose_file_with_another_name():
    assert found(COMPOSE, "stack.yml")  # found by its services: key


@pytest.mark.parametrize(
    "ports",
    [
        '["0.0.0.0:3306:3306"]',
        '["[::]:27017:27017"]',
        "\n      - target: 5432\n        published: 5432",
    ],
)
def test_database_ports_on_every_address(ports):
    text = f"services:\n  db:\n    image: x\n    ports: {ports}\n"
    assert [rule for rule, _ in found(text, "compose.yml")] == ["ZTG-CTR-008"]


@pytest.mark.parametrize(
    "ports",
    [
        '["127.0.0.1:5432:5432"]',
        '["5432"]',
        '["8080:8080"]',
        "\n      - target: 5432\n        published: 5432\n        host_ip: 127.0.0.1",
    ],
)
def test_ports_that_are_not_open_databases(ports):
    text = f"services:\n  db:\n    image: x\n    ports: {ports}\n"
    assert found(text, "compose.yml") == []


def test_a_safe_compose_file():
    text = (
        'services:\n  web:\n    image: web:1.2\n    volumes: ["./data:/data:ro"]\n'
        "    environment:\n      DOCKER_HOST: unix:///var/run/docker.sock\n"
    )
    assert found(text, "docker-compose.yml") == []


# --- Kubernetes -------------------------------------------------------------------------------

POD = """apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  hostPID: true
  containers:
    - name: app
      image: app:1.0
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
      env:
        - name: DB_PASSWORD
          value: "s3cr3tPassw0rd"
        - name: API_KEY
          valueFrom:
            secretKeyRef: { name: app, key: api }
        - name: LOG_LEVEL
          value: debug
        - name: TOKEN_PATH
          value: /var/run/secrets/token
  volumes:
    - name: docker
      hostPath:
        path: /var/run/docker.sock
"""


def test_a_kubernetes_pod():
    assert found(POD, "pod.yaml") == [
        ("ZTG-CTR-006", 6),
        ("ZTG-CTR-004", 11),
        ("ZTG-CTR-007", 12),
        ("ZTG-CTR-009", 15),
        ("ZTG-CTR-005", 26),
    ]


def test_a_safe_kubernetes_pod():
    text = """apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
      env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef: { name: db, key: password }
"""
    assert found(text, "pod.yaml") == []


@pytest.mark.parametrize(
    "text",
    [
        "privileged: true\n",  # not a Compose or Kubernetes file
        "on: push\njobs:\n  a:\n    services:\n      db:\n        privileged: true\n",
        "",
        "{",
    ],
)
def test_other_yaml_files(text):
    assert found(text, "config.yml") == []
