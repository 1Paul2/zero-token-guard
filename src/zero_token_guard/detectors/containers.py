"""Rules for Dockerfiles, Compose files and Kubernetes manifests (#158). Works offline.

Dockerfile:
- ZTG-CTR-001 A `RUN` that downloads a script and runs it (`curl ... | sh`).
- ZTG-CTR-002 `ADD http://...`: a file downloaded without encryption into the image.
- ZTG-CTR-003 (medium) The last stage runs as root: no `USER`, or `USER root`.

Compose and Kubernetes:
- ZTG-CTR-004 `privileged: true`: the container can do anything the host can.
- ZTG-CTR-005 The Docker socket mounted in a container, which then controls every container of
  the host and, through them, the host itself.
- ZTG-CTR-006 The network, processes or memory of the host shared with the container
  (`hostNetwork`, `hostPID`, `hostIPC`, `network_mode: host`, `pid: host`).
- ZTG-CTR-007 (medium) `allowPrivilegeEscalation: true`.
- ZTG-CTR-008 (medium) The port of a database published on every address (`5432:5432`),
  instead of only on the machine (`127.0.0.1:5432:5432`).
- ZTG-CTR-009 A secret written as a plain `value` in the `env` of a Kubernetes container,
  instead of read from a Secret (`valueFrom.secretKeyRef`).

Secrets written in `ENV` or `ARG` lines of a Dockerfile are found by the secrets detector.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.sources import downloads_and_runs
from zero_token_guard.detectors.yaml_lines import Node, parse
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "containers"
CHEAT_SHEET_DOCKER = "Docker_Security_Cheat_Sheet"
CHEAT_SHEET_KUBERNETES = "Kubernetes_Security_Cheat_Sheet"


def _rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet=CHEAT_SHEET_DOCKER) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet, DETECTOR_NAME)
    )


DOWNLOADED_SCRIPT_RULE = _rule(
    "ZTG-CTR-001",
    "Container build runs a downloaded script",
    Severity.HIGH,
    "CWE-494",
    "A08",
    "download a fixed version, check its sha256 (echo '<hash>  file' | sha256sum -c) and only "
    "then run it, or install it from the package manager of the image",
)
PLAIN_HTTP_ADD_RULE = _rule(
    "ZTG-CTR-002",
    "Container file downloaded without encryption",
    Severity.HIGH,
    "CWE-494",
    "A08",
    "download it over https://, with ADD --checksum=sha256:<hash>",
)
ROOT_USER_RULE = _rule(
    "ZTG-CTR-003",
    "Container runs as root",
    Severity.MEDIUM,
    "CWE-250",
    "A02",
    "create a user and add USER <name> to the last stage",
)
PRIVILEGED_RULE = _rule(
    "ZTG-CTR-004",
    "Privileged container",
    Severity.HIGH,
    "CWE-250",
    "A02",
    "remove privileged: true and add only the capabilities that are needed (cap_add)",
)
DOCKER_SOCKET_RULE = _rule(
    "ZTG-CTR-005",
    "Docker socket mounted in a container",
    Severity.HIGH,
    "CWE-250",
    "A02",
    "do not mount /var/run/docker.sock; if a tool needs the Docker API, put a proxy in front "
    "that allows only the calls it needs",
)
HOST_NAMESPACE_RULE = _rule(
    "ZTG-CTR-006",
    "Container shares the namespaces of the host",
    Severity.HIGH,
    "CWE-250",
    "A02",
    "remove host networking, hostPID and hostIPC, and publish only the ports that are needed",
    CHEAT_SHEET_KUBERNETES,
)
ESCALATION_RULE = _rule(
    "ZTG-CTR-007",
    "Container allows privilege escalation",
    Severity.MEDIUM,
    "CWE-250",
    "A02",
    "set allowPrivilegeEscalation: false",
    CHEAT_SHEET_KUBERNETES,
)
OPEN_DATABASE_RULE = _rule(
    "ZTG-CTR-008",
    "Database port open on every address",
    Severity.MEDIUM,
    "CWE-1327",
    "A02",
    "publish it only on the machine (127.0.0.1:5432:5432), or not at all if only other "
    "containers use it",
)
MANIFEST_SECRET_RULE = _rule(
    "ZTG-CTR-009",
    "Secret written in a Kubernetes manifest",
    Severity.HIGH,
    "CWE-798",
    "A07",
    "keep it in a Secret and read it with valueFrom.secretKeyRef",
    CHEAT_SHEET_KUBERNETES,
)

DOCKERFILE = re.compile(
    r"^(?:docker|container)file(?:[.\-_][\w.\-]+)?$|\.(?:docker|container)file$", re.I
)
NOT_DOCKERFILE = frozenset(
    {".py", ".js", ".ts", ".md", ".txt", ".json", ".yml", ".yaml", ".sh", ".toml", ".j2"}
)
COMPOSE = re.compile(r"^(?:docker-)?compose(?:[.\-_][\w.\-]+)?\.ya?ml$", re.I)
#: Ports that databases, caches and search engines listen on.
DATABASE_PORTS = frozenset(
    {
        "1433", "1521", "3306", "5432", "5984", "6379", "7687", "8086", "9042", "9200",
        "11211", "26257", "27017", "28015",
    }
)  # fmt: skip
SECRET_NAME = re.compile(
    r"(?i)password|passwd|secret|token|api_?key|access_?key|private_?key|credentials?"
)
NOT_SECRET_NAME = re.compile(r"(?i)_(?:path|file|dir|url|uri|name|id|length|ttl)$")
ROOT_USERS = frozenset({"root", "0", "root:root", "0:0"})
NON_ROOT_BASE = re.compile(r"(?i)nonroot|rootless|non-root")


def is_dockerfile(name: str) -> bool:
    """`Dockerfile`, `Dockerfile.dev`, `api.Dockerfile`, `Containerfile`; not `Dockerfile.py`."""
    return bool(DOCKERFILE.search(name)) and Path(name).suffix.casefold() not in NOT_DOCKERFILE


class ContainersDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return is_dockerfile(path.name) or path.suffix.casefold() in {".yml", ".yaml"}

    def scan(self, source: SourceFile) -> list[Finding]:
        if is_dockerfile(source.path.name):
            found = _dockerfile(source)
        else:
            found = _manifests(source)
        unique = {(f.rule_id, f.line): f for f in found}
        return sorted(unique.values(), key=lambda f: (f.line, f.rule_id))


# --- Dockerfile -------------------------------------------------------------------------------


def _instructions(text: str) -> Iterator[tuple[int, str, str]]:
    """Each instruction as (line, name in upper case, arguments), with continued lines and
    here-documents (`RUN <<EOF`) joined."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start = index
        line = lines[index].strip()
        index += 1
        if not line or line.startswith("#"):
            continue
        parts = [line]
        while parts[-1].endswith("\\") and index < len(lines):
            parts[-1] = parts[-1][:-1]
            following = lines[index].strip()
            index += 1
            if not following.startswith("#"):
                parts.append(following)
        joined = " ".join(parts)
        heredoc = re.search(r"<<-?\s*['\"]?(\w+)['\"]?", joined)
        if heredoc:
            end = heredoc.group(1)
            while index < len(lines) and lines[index].strip() != end:
                joined += "\n" + lines[index]
                index += 1
            index += 1
        name, _, arguments = joined.partition(" ")
        yield start + 1, name.upper(), arguments.strip()


def _dockerfile(source: SourceFile) -> list[Finding]:
    found = []
    users: dict[str, str] = {}  # the user of each named stage
    stage_line, stage_name, stage_user, base = 0, "", "", ""
    for line, name, arguments in _instructions(source.text):
        if name == "FROM":
            if stage_name:
                users[stage_name] = stage_user
            words = arguments.split()
            words = [w for w in words if not w.startswith("--")]
            base = words[0] if words else ""
            stage_name = words[2].casefold() if len(words) >= 3 and words[1].upper() == "AS" else ""
            stage_line, stage_user = line, users.get(base.casefold(), "")
        elif name == "USER":
            stage_user = arguments.split()[0] if arguments.split() else ""
        elif name == "RUN" and downloads_and_runs(arguments):
            found.append(DOWNLOADED_SCRIPT_RULE.finding(source.path, line))
        elif name == "ADD" and re.search(r"(?:^|\s)http://", arguments):
            found.append(PLAIN_HTTP_ADD_RULE.finding(source.path, line))
    if stage_line and _is_root(stage_user) and not NON_ROOT_BASE.search(base):
        message = f"{ROOT_USER_RULE.title}: the last stage (FROM {base}) has no USER"
        if stage_user:
            message = f"{ROOT_USER_RULE.title}: the last stage sets USER {stage_user}"
        found.append(ROOT_USER_RULE.finding(source.path, stage_line, message))
    return found


def _is_root(user: str) -> bool:
    return not user or user.casefold() in ROOT_USERS or user.startswith(("0:", "root:"))


# --- Compose and Kubernetes -------------------------------------------------------------------


def _manifests(source: SourceFile) -> list[Finding]:
    root = parse(source.text)
    keys = {child.key for child in root.children}
    compose = bool(COMPOSE.search(source.path.name)) or (
        "services" in keys and "apiVersion" not in keys and "jobs" not in keys
    )
    kubernetes = {"apiVersion", "kind"} <= keys
    if not (compose or kubernetes):
        return []
    found = []
    for node, ancestors in _walk(root, ()):
        key = node.key
        value = node.text.strip().casefold() if not node.children else ""
        above = {a.key for a in ancestors}
        if key == "privileged" and value == "true":
            found.append(PRIVILEGED_RULE.finding(source.path, node.line))
        elif key in {"hostNetwork", "hostPID", "hostIPC"} and value == "true":
            found.append(_host_namespace(source, node, f"{key}: true"))
        elif compose and key in {"network_mode", "pid", "ipc"} and value == "host":
            found.append(_host_namespace(source, node, f"{key}: host"))
        elif key == "allowPrivilegeEscalation" and value == "true":
            found.append(ESCALATION_RULE.finding(source.path, node.line))
        elif "docker.sock" in node.value and above & {"volumes", "hostPath"}:
            found.append(DOCKER_SOCKET_RULE.finding(source.path, node.line))
        elif compose and key is None and "ports" in _parent_keys(ancestors):
            port = _open_database_port(node)
            if port:
                message = f"{OPEN_DATABASE_RULE.title}: port {port}"
                found.append(OPEN_DATABASE_RULE.finding(source.path, node.line, message))
        elif kubernetes and key is None and _parent_keys(ancestors)[-1:] == ["env"]:
            name, value_node = node.get("name"), node.get("value")
            if name and value_node and _is_secret(name.text, value_node):
                message = f"{MANIFEST_SECRET_RULE.title}: {name.text}"
                found.append(MANIFEST_SECRET_RULE.finding(source.path, value_node.line, message))
    return found


def _host_namespace(source: SourceFile, node: Node, what: str) -> Finding:
    message = f"{HOST_NAMESPACE_RULE.title}: {what}"
    return HOST_NAMESPACE_RULE.finding(source.path, node.line, message)


def _walk(node: Node, ancestors: tuple[Node, ...]) -> Iterator[tuple[Node, tuple[Node, ...]]]:
    for child in node.children:
        yield child, ancestors
        yield from _walk(child, (*ancestors, child))


def _parent_keys(ancestors: tuple[Node, ...]) -> list[str]:
    return [a.key for a in ancestors if a.key is not None]


def _open_database_port(item: Node) -> str | None:
    """The database port that a `ports` item publishes on every address, if any."""
    if item.children:  # long syntax: target, published, host_ip
        target = item.get("target")
        host = item.get("host_ip")
        published = item.get("published")
        if target is None or published is None:
            return None
        port, host_ip = target.text.strip(), host.text.strip() if host else ""
    else:
        parts = item.text.strip().split("/")[0].rsplit(":", 2)
        port = parts[-1]
        host_ip = parts[0] if len(parts) == 3 else ""
        if len(parts) == 1:
            return None  # only the port of the container: the host port is chosen at random
    if port not in DATABASE_PORTS:
        return None
    return port if host_ip.strip("[]") in {"", "0.0.0.0", "::"} else None


def _is_secret(name: str, value: Node) -> bool:
    """A value written for a variable named like a secret, that is not a path, an address or a
    placeholder."""
    if not SECRET_NAME.search(name) or NOT_SECRET_NAME.search(name):
        return False
    text = value.text.strip()
    if len(text) < 8 or "$" in text or "{{" in text or text.startswith(("<", "/", "./", "http")):
        return False
    lowered = text.casefold()
    return not any(word in lowered for word in ("changeme", "example", "placeholder", "xxxx"))
