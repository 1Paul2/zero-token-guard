"""Rules for Terraform files (#161). Works offline.

Agents open things to the whole internet to "make it work": a firewall rule for SSH from any
address, a public bucket, a database with a public address. Ports 80 and 443 open to everyone
are how websites work, so they are not reported.

- ZTG-TF-001 An administration or database port (SSH, RDP, MySQL, Redis...) open to
  `0.0.0.0/0` or `::/0` in AWS security groups, Google Cloud firewalls or Azure network rules,
  also when every port is open, and the API of a GKE cluster open to every address.
- ZTG-TF-002 A bucket or container where anyone can write (`public-read-write`, `allUsers`
  with a role that writes).
- ZTG-TF-003 (medium) A bucket or container that anyone can read: right for a public website,
  wrong for anything else.
- ZTG-TF-004 A database with a public address (`publicly_accessible = true`) or a database
  firewall open to every address.
- ZTG-TF-005 An IAM policy that allows every action on every resource, or an Azure role
  that allows every action.

Secrets written in `.tf` and `.tfvars` values are reported by the secrets detector.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.hcl import Attribute, Block, parse
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "terraform"
CHEAT_SHEET = "Infrastructure_as_Code_Security_Cheat_Sheet"


def _rule(rule_id, title, severity, cwe, owasp, fix_hint) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, CHEAT_SHEET, DETECTOR_NAME)
    )


OPEN_PORT_RULE = _rule(
    "ZTG-TF-001",
    "Administration or database port open to the internet",
    Severity.HIGH,
    "CWE-284",
    "A01",
    "allow only the addresses that need it (your office or VPN range), or reach the machine "
    "through a bastion, SSM Session Manager or IAP",
)
PUBLIC_WRITE_RULE = _rule(
    "ZTG-TF-002",
    "Storage that anyone can change",
    Severity.HIGH,
    "CWE-732",
    "A01",
    "remove the public grant; let only your own roles or service accounts write",
)
PUBLIC_READ_RULE = _rule(
    "ZTG-TF-003",
    "Storage that anyone can read",
    Severity.MEDIUM,
    "CWE-732",
    "A01",
    "keep the bucket private and serve public files through a CDN or signed URLs, unless "
    "every file in it is meant to be public",
)
PUBLIC_DATABASE_RULE = _rule(
    "ZTG-TF-004",
    "Database reachable from the internet",
    Severity.HIGH,
    "CWE-284",
    "A01",
    "keep the database in a private network (publicly_accessible = false) and connect "
    "through the application, a VPN or a bastion",
)
ADMIN_POLICY_RULE = _rule(
    "ZTG-TF-005",
    "IAM policy that allows every action on every resource",
    Severity.HIGH,
    "CWE-250",
    "A02",
    "list only the actions and resources the role needs (least privilege)",
)

#: Ports that should never be open to everyone, with the service that uses them.
SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "Windows RPC",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2049: "NFS",
    2375: "Docker",
    2376: "Docker",
    2379: "etcd",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5601: "Kibana",
    5900: "VNC",
    5984: "CouchDB",
    6379: "Redis",
    6443: "Kubernetes API",
    9042: "Cassandra",
    9200: "Elasticsearch",
    10250: "kubelet",
    11211: "Memcached",
    27017: "MongoDB",
}
EVERYONE = {"0.0.0.0/0", "::/0"}
AZURE_EVERYONE = {"*", "0.0.0.0/0", "::/0", "internet", "any"}
ALL_PROTOCOLS = {"-1", "all", "*"}
PORT_PROTOCOLS = {"tcp", "udp", "6", "17"}
PUBLIC_MEMBERS = {"allusers", "allauthenticatedusers"}
READ_ROLES = re.compile(r"viewer|reader|legacyobjectreader|legacybucketreader", re.IGNORECASE)
PUBLIC_DATABASES = (
    "aws_db_instance",
    "aws_rds_cluster_instance",
    "aws_redshift_cluster",
    "aws_dms_replication_instance",
)
DATABASE_FIREWALLS = (
    "azurerm_postgresql_firewall_rule",
    "azurerm_postgresql_flexible_server_firewall_rule",
    "azurerm_mysql_firewall_rule",
    "azurerm_mysql_flexible_server_firewall_rule",
    "azurerm_mariadb_firewall_rule",
    "azurerm_mssql_firewall_rule",
    "azurerm_sql_firewall_rule",
    "azurerm_cosmosdb_postgresql_firewall_rule",
)
POLICY_ATTRIBUTES = ("policy", "assume_role_policy", "inline_policy")
#: `Action` (not `NotAction`) with the value `*` or `["*"]`, in JSON or in `jsonencode`.
ACTION_ALL = re.compile(r'(?<![\w"])"?Action"?\s*[:=]\s*\[?\s*"\*(?::\*)?"\s*[\],\n}]')
RESOURCE_ALL = re.compile(r'(?<![\w"])"?Resource"?\s*[:=]\s*\[?\s*"\*"\s*[\],\n}]')
DENY = re.compile(r'(?<![\w"])"?Effect"?\s*[:=]\s*"Deny"')


def is_terraform(name: str) -> bool:
    return name.casefold().endswith((".tf", ".tfvars"))


class TerraformDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return path.name.casefold().endswith(".tf")

    def scan(self, source: SourceFile) -> list[Finding]:
        if "{" not in source.text:
            return []
        root = parse(source.text)
        found = [
            *_open_ports(root, source.path),
            *_public_storage(root, source.path),
            *_public_databases(root, source.path),
            *_admin_policies(root, source.path),
        ]
        return sorted(found, key=lambda f: (f.line, f.rule_id))


# --- ZTG-TF-001 -------------------------------------------------------------------------------


def _open_ports(root: Block, path: Path) -> Iterator[Finding]:
    for group in root.resources("aws_security_group"):
        for rule in group.children("ingress"):
            yield from _aws_rule(rule, path)
    for rule in root.resources("aws_security_group_rule"):
        if (rule.get("type") and rule.get("type").string()) == "ingress":
            yield from _aws_rule(rule, path)
    for rule in root.resources("aws_vpc_security_group_ingress_rule"):
        yield from _aws_rule(rule, path)
    for firewall in root.resources("google_compute_firewall"):
        yield from _google_firewall(firewall, path)
    for rule in root.resources("azurerm_network_security_rule"):
        yield from _azure_rule(rule, path)
    for group in root.resources("azurerm_network_security_group"):
        for rule in group.children("security_rule"):
            yield from _azure_rule(rule, path)
    for cluster in root.resources("google_container_cluster"):
        for networks in cluster.children("master_authorized_networks_config"):
            for block in networks.children("cidr_blocks"):
                cidr = block.get("cidr_block")
                if cidr is not None and EVERYONE & set(cidr.strings()):
                    yield _open_port(path, cidr.line, "the Kubernetes API")


def _aws_rule(rule: Block, path: Path) -> Iterator[Finding]:
    sources = [
        rule.get(name) for name in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6")
    ]
    opened = next((a for a in sources if a and EVERYONE & set(a.strings())), None)
    if opened is None:
        return
    protocol = _first(rule.get("protocol") or rule.get("ip_protocol"))
    if protocol is None:
        return
    if protocol.casefold() in ALL_PROTOCOLS:
        what = "every port"
    elif protocol.casefold() in PORT_PROTOCOLS:
        low, high = _number(rule.get("from_port")), _number(rule.get("to_port"))
        if low is None or high is None:
            return
        what = _sensitive(low, high)
    else:
        return
    if what:
        yield _open_port(path, opened.line, what)


def _google_firewall(firewall: Block, path: Path) -> Iterator[Finding]:
    direction = _first(firewall.get("direction"))
    sources = firewall.get("source_ranges")
    if (direction or "INGRESS").upper() != "INGRESS" or sources is None:
        return
    if not EVERYONE & set(sources.strings()):
        return
    for allow in firewall.children("allow"):
        protocol = (_first(allow.get("protocol")) or "").casefold()
        ports = allow.get("ports")
        if protocol in ALL_PROTOCOLS or (protocol in PORT_PROTOCOLS and ports is None):
            what = "every port"
        elif protocol in PORT_PROTOCOLS and ports is not None:
            what = _sensitive_specs(ports.strings())
        else:
            continue
        if what:
            yield _open_port(path, sources.line, what)
            return


def _azure_rule(rule: Block, path: Path) -> Iterator[Finding]:
    if (_first(rule.get("direction")) or "").casefold() != "inbound":
        return
    if (_first(rule.get("access")) or "").casefold() != "allow":
        return
    prefixes = rule.get("source_address_prefix") or rule.get("source_address_prefixes")
    if prefixes is None or not AZURE_EVERYONE & {s.casefold() for s in prefixes.strings()}:
        return
    ports = rule.get("destination_port_range") or rule.get("destination_port_ranges")
    if ports is None:
        return
    what = _sensitive_specs(ports.strings())
    if what:
        yield _open_port(path, prefixes.line, what)


def _sensitive_specs(specs: list[str]) -> str | None:
    """The first sensitive port in specs such as `22`, `1000-2000` or `*`."""
    for spec in specs:
        if spec.strip() == "*":
            return "every port"
        match = re.fullmatch(r"\s*(\d+)\s*(?:-\s*(\d+))?\s*", spec)
        if match:
            low = int(match.group(1))
            what = _sensitive(low, int(match.group(2) or low))
            if what:
                return what
    return None


def _sensitive(low: int, high: int) -> str | None:
    if low <= 1 and high >= 65535:
        return "every port"
    for port, service in SENSITIVE_PORTS.items():
        if low <= port <= high:
            return f"port {port} ({service})"
    return None


def _open_port(path: Path, line: int, what: str) -> Finding:
    message = f"{OPEN_PORT_RULE.title}: {what} open to 0.0.0.0/0"
    return OPEN_PORT_RULE.finding(path, line, message)


# --- ZTG-TF-002, ZTG-TF-003 -------------------------------------------------------------------


def _public_storage(root: Block, path: Path) -> Iterator[Finding]:
    for bucket in root.resources("aws_s3_bucket", "aws_s3_bucket_acl", "alicloud_oss_bucket"):
        acl = bucket.get("acl")
        value = _first(acl)
        if value == "public-read-write":
            yield PUBLIC_WRITE_RULE.finding(path, acl.line)
        elif value in ("public-read", "authenticated-read"):
            yield PUBLIC_READ_RULE.finding(path, acl.line)
    for grant in root.resources(
        "google_storage_bucket_iam_member",
        "google_storage_bucket_iam_binding",
        "google_storage_bucket_access_control",
        "google_storage_default_object_access_control",
        "google_storage_object_access_control",
    ):
        members = grant.get("member") or grant.get("members") or grant.get("entity")
        if members is None or not PUBLIC_MEMBERS & {m.casefold() for m in members.strings()}:
            continue
        role = _first(grant.get("role")) or ""
        rule = PUBLIC_READ_RULE if READ_ROLES.search(role) else PUBLIC_WRITE_RULE
        yield rule.finding(path, members.line)
    for acl in root.resources(
        "google_storage_bucket_acl",
        "google_storage_object_acl",
        "google_storage_default_object_acl",
    ):
        predefined = acl.get("predefined_acl")
        entities = acl.get("role_entity")
        if predefined is not None and _first(predefined) == "publicReadWrite":
            yield PUBLIC_WRITE_RULE.finding(path, predefined.line)
        elif predefined is not None and _first(predefined) in ("publicRead", "authenticatedRead"):
            yield PUBLIC_READ_RULE.finding(path, predefined.line)
        elif entities is not None:
            public = [
                e for e in entities.strings() if e.split(":")[-1].casefold() in PUBLIC_MEMBERS
            ]
            if any(not e.upper().startswith("READER:") for e in public):
                yield PUBLIC_WRITE_RULE.finding(path, entities.line)
            elif public:
                yield PUBLIC_READ_RULE.finding(path, entities.line)
    for container in root.resources("azurerm_storage_container"):
        access = container.get("container_access_type")
        if _first(access) in ("blob", "container"):
            yield PUBLIC_READ_RULE.finding(path, access.line)


# --- ZTG-TF-004 -------------------------------------------------------------------------------


def _public_databases(root: Block, path: Path) -> Iterator[Finding]:
    for database in root.resources(*PUBLIC_DATABASES):
        public = database.get("publicly_accessible")
        if public is not None and public.is_true():
            yield PUBLIC_DATABASE_RULE.finding(path, public.line)
    for instance in root.resources("google_sql_database_instance"):
        for block in instance.walk():
            if block.kind == "authorized_networks":
                value = block.get("value")
                if value is not None and EVERYONE & set(value.strings()):
                    yield PUBLIC_DATABASE_RULE.finding(path, value.line)
    for rule in root.resources(*DATABASE_FIREWALLS):
        start, end = _first(rule.get("start_ip_address")), _first(rule.get("end_ip_address"))
        if start == "0.0.0.0" and end == "255.255.255.255":
            yield PUBLIC_DATABASE_RULE.finding(path, rule.get("end_ip_address").line)


# --- ZTG-TF-005 -------------------------------------------------------------------------------


def _admin_policies(root: Block, path: Path) -> Iterator[Finding]:
    for document in root.resources("aws_iam_policy_document"):
        for statement in document.children("statement"):
            effect = _first(statement.get("effect")) or "Allow"
            actions, resources = statement.get("actions"), statement.get("resources")
            if (
                effect == "Allow"
                and actions is not None
                and resources is not None
                and {"*", "*:*"} & set(actions.strings())
                and "*" in resources.strings()
            ):
                yield ADMIN_POLICY_RULE.finding(path, actions.line)
    for role in root.resources("azurerm_role_definition"):
        for permissions in role.children("permissions"):
            actions = permissions.get("actions")
            if actions is not None and "*" in actions.strings():
                yield ADMIN_POLICY_RULE.finding(path, actions.line)
    for block in root.walk():
        for name in POLICY_ATTRIBUTES:
            policy = block.get(name)
            if policy is not None:
                line = _admin_statement(policy)
                if line is not None:
                    yield ADMIN_POLICY_RULE.finding(path, line)


def _admin_statement(policy: Attribute) -> int | None:
    """The line of a statement that allows every action on every resource, in a JSON policy
    or a `jsonencode` value."""
    text = policy.value
    for action in ACTION_ALL.finditer(text):
        start, end = _enclosing(text, action.start())
        statement = text[start:end]
        if RESOURCE_ALL.search(statement) and not DENY.search(statement):
            return policy.line + text.count("\n", 0, action.start())
    return None


def _enclosing(text: str, position: int) -> tuple[int, int]:
    """The start and end of the `{...}` object around a position."""
    depth, start = 0, 0
    for index in range(position - 1, -1, -1):
        if text[index] == "}":
            depth += 1
        elif text[index] == "{":
            if depth == 0:
                start = index
                break
            depth -= 1
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return start, index + 1
    return start, len(text)


# --- values -----------------------------------------------------------------------------------


def _first(attribute: Attribute | None) -> str | None:
    """The value of an attribute that is one string or word, or its first string."""
    if attribute is None:
        return None
    value = attribute.string()
    if value is not None:
        return value
    strings = attribute.strings()
    return strings[0] if strings else None


def _number(attribute: Attribute | None) -> int | None:
    return None if attribute is None else attribute.number()
