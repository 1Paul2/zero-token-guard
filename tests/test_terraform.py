"""Rules for Terraform files (#161)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import SecretsDetector, SourceFile, TerraformDetector
from zero_token_guard.detectors.terraform import is_terraform


def found(text, name="main.tf"):
    detector = TerraformDetector()
    assert detector.handles(Path(name))
    return [(f.rule_id, f.line) for f in detector.scan(SourceFile(Path(name), text))]


def messages(text):
    return [f.message for f in TerraformDetector().scan(SourceFile(Path("main.tf"), text))]


def test_terraform_names():
    assert is_terraform("main.tf") and is_terraform("prod.tfvars") and is_terraform("X.TF")
    assert not is_terraform("main.tf.json") and not is_terraform("tf.py")
    assert not TerraformDetector().handles(Path("prod.tfvars"))


# --- ZTG-TF-001 -------------------------------------------------------------------------------


def aws_ingress(port, cidr='"0.0.0.0/0"', protocol='"tcp"', to_port=None):
    return (
        'resource "aws_security_group" "web" {\n'
        "  ingress {\n"
        f"    from_port   = {port}\n"
        f"    to_port     = {port if to_port is None else to_port}\n"
        f"    protocol    = {protocol}\n"
        f"    cidr_blocks = [{cidr}]\n"
        "  }\n"
        "}\n"
    )


@pytest.mark.parametrize("port", [22, 3389, 3306, 5432, 6379, 27017, '"22"'])
def test_sensitive_port_open(port):
    assert found(aws_ingress(port)) == [("ZTG-TF-001", 6)]


def test_the_message_names_the_port():
    assert messages(aws_ingress(5432)) == [
        "Administration or database port open to the internet: port 5432 (PostgreSQL) open to "
        "0.0.0.0/0"
    ]


@pytest.mark.parametrize(
    "rule",
    [
        aws_ingress(0, protocol='"-1"'),
        aws_ingress(0, protocol='"all"'),
        aws_ingress(0, to_port=65535),
        aws_ingress(20, to_port=25),
        aws_ingress(22, cidr='"::/0"'),
    ],
)
def test_wide_rules(rule):
    assert found(rule) == [("ZTG-TF-001", 6)]


@pytest.mark.parametrize(
    "rule",
    [
        aws_ingress(443),
        aws_ingress(80),
        aws_ingress(8080),
        aws_ingress(22, cidr='"10.0.0.0/8"'),
        aws_ingress(22, cidr="var.office_cidr"),
        aws_ingress("var.port"),
        aws_ingress(-1, protocol='"icmp"'),
        aws_ingress(22).replace("ingress", "egress"),
        "# " + aws_ingress(22).replace("\n", "\n# "),
    ],
)
def test_rules_that_are_not_reported(rule):
    assert found(rule) == []


def test_security_group_rules():
    text = (
        'resource "aws_security_group_rule" "ssh" {\n'
        '  type        = "ingress"\n'
        "  from_port   = 22\n"
        "  to_port     = 22\n"
        '  protocol    = "tcp"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n"
        'resource "aws_security_group_rule" "out" {\n'
        '  type        = "egress"\n'
        "  from_port   = 0\n"
        "  to_port     = 0\n"
        '  protocol    = "-1"\n'
        '  cidr_blocks = ["0.0.0.0/0"]\n'
        "}\n"
        'resource "aws_vpc_security_group_ingress_rule" "rdp" {\n'
        '  cidr_ipv4   = "0.0.0.0/0"\n'
        "  from_port   = 3389\n"
        "  to_port     = 3389\n"
        '  ip_protocol = "tcp"\n'
        "}\n"
    )
    assert found(text) == [("ZTG-TF-001", 6), ("ZTG-TF-001", 16)]


def google_firewall(allow, sources='["0.0.0.0/0"]', direction=""):
    return (
        'resource "google_compute_firewall" "fw" {\n'
        '  network       = "default"\n'
        f"  source_ranges = {sources}\n"
        f"  {direction}\n"
        f"  allow {{\n    {allow}\n  }}\n"
        "}\n"
    )


@pytest.mark.parametrize(
    "allow",
    [
        'protocol = "tcp"\n    ports = ["80", "22"]',
        'protocol = "tcp"\n    ports = ["3000-4000"]',
        'protocol = "tcp"',
        'protocol = "all"',
    ],
)
def test_google_firewall_open(allow):
    assert found(google_firewall(allow)) == [("ZTG-TF-001", 3)]


@pytest.mark.parametrize(
    "rule",
    [
        google_firewall('protocol = "tcp"\n    ports = ["80", "443"]'),
        google_firewall('protocol = "icmp"'),
        google_firewall('protocol = "tcp"\n    ports = ["22"]', sources='["35.235.240.0/20"]'),
        google_firewall('protocol = "all"', direction='direction = "EGRESS"'),
    ],
)
def test_google_firewall_not_reported(rule):
    assert found(rule) == []


def azure_rule(port, source='"*"', direction="Inbound", access="Allow"):
    return (
        'resource "azurerm_network_security_group" "nsg" {\n'
        "  security_rule {\n"
        f'    direction                  = "{direction}"\n'
        f'    access                     = "{access}"\n'
        '    protocol                   = "Tcp"\n'
        f"    source_address_prefix      = {source}\n"
        f"    destination_port_range     = {port}\n"
        "  }\n"
        "}\n"
    )


@pytest.mark.parametrize(
    "rule",
    [
        azure_rule('"22"'),
        azure_rule('"3389"', source='"Internet"'),
        azure_rule('"*"'),
        azure_rule('"1000-4000"', source='"0.0.0.0/0"'),
    ],
)
def test_azure_rule_open(rule):
    assert found(rule) == [("ZTG-TF-001", 6)]


@pytest.mark.parametrize(
    "rule",
    [
        azure_rule('"443"'),
        azure_rule('"22"', source='"10.0.0.0/16"'),
        azure_rule('"22"', direction="Outbound"),
        azure_rule('"22"', access="Deny"),
    ],
)
def test_azure_rule_not_reported(rule):
    assert found(rule) == []


def test_kubernetes_api_open():
    text = (
        'resource "google_container_cluster" "gke" {\n'
        "  master_authorized_networks_config {\n"
        "    cidr_blocks {\n"
        '      cidr_block = "0.0.0.0/0"\n'
        "    }\n"
        "  }\n"
        "}\n"
    )
    assert found(text) == [("ZTG-TF-001", 4)]
    assert found(text.replace("0.0.0.0/0", "10.0.0.0/8")) == []


# --- ZTG-TF-002, ZTG-TF-003 -------------------------------------------------------------------


@pytest.mark.parametrize(
    "acl, rule",
    [
        ("public-read-write", "ZTG-TF-002"),
        ("public-read", "ZTG-TF-003"),
        ("authenticated-read", "ZTG-TF-003"),
    ],
)
def test_public_s3_buckets(acl, rule):
    text = (
        f'resource "aws_s3_bucket_acl" "a" {{\n  bucket = aws_s3_bucket.a.id\n  acl = "{acl}"\n}}\n'
    )
    assert found(text) == [(rule, 3)]


def test_private_s3_buckets():
    for acl in ("private", "log-delivery-write"):
        assert found(f'resource "aws_s3_bucket" "a" {{\n  acl = "{acl}"\n}}\n') == []


@pytest.mark.parametrize(
    "role, member, rule",
    [
        ("roles/storage.objectViewer", '"allUsers"', "ZTG-TF-003"),
        ("roles/storage.legacyObjectReader", '"allAuthenticatedUsers"', "ZTG-TF-003"),
        ("roles/storage.objectAdmin", '"allUsers"', "ZTG-TF-002"),
        ("roles/storage.objectCreator", '"allUsers"', "ZTG-TF-002"),
    ],
)
def test_public_google_buckets(role, member, rule):
    text = (
        'resource "google_storage_bucket_iam_member" "m" {\n'
        "  bucket = google_storage_bucket.b.name\n"
        f'  role   = "{role}"\n'
        f"  member = {member}\n"
        "}\n"
    )
    assert found(text) == [(rule, 4)]
    assert found(text.replace(member, '"user:me@example.com"')) == []


def test_google_bucket_acls():
    text = (
        'resource "google_storage_bucket_acl" "a" {\n'
        '  predefined_acl = "publicReadWrite"\n'
        "}\n"
        'resource "google_storage_bucket_acl" "b" {\n'
        '  role_entity = ["OWNER:project-owners-1", "READER:allUsers"]\n'
        "}\n"
        'resource "google_storage_bucket_acl" "c" {\n'
        '  role_entity = ["WRITER:allUsers"]\n'
        "}\n"
    )
    assert found(text) == [("ZTG-TF-002", 2), ("ZTG-TF-003", 5), ("ZTG-TF-002", 8)]


def test_public_azure_containers():
    text = 'resource "azurerm_storage_container" "c" {\n  container_access_type = "blob"\n}\n'
    assert found(text) == [("ZTG-TF-003", 2)]
    assert found(text.replace('"blob"', '"private"')) == []


# --- ZTG-TF-004 -------------------------------------------------------------------------------


def test_public_databases():
    text = (
        'resource "aws_db_instance" "db" {\n'
        '  engine              = "postgres"\n'
        "  publicly_accessible = true\n"
        "}\n"
        'resource "aws_db_instance" "private" {\n'
        "  publicly_accessible = false\n"
        "}\n"
        'resource "google_sql_database_instance" "sql" {\n'
        "  settings {\n"
        "    ip_configuration {\n"
        "      authorized_networks {\n"
        '        value = "0.0.0.0/0"\n'
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        'resource "azurerm_mssql_firewall_rule" "all" {\n'
        '  start_ip_address = "0.0.0.0"\n'
        '  end_ip_address   = "255.255.255.255"\n'
        "}\n"
        'resource "azurerm_mssql_firewall_rule" "azure_services" {\n'
        '  start_ip_address = "0.0.0.0"\n'
        '  end_ip_address   = "0.0.0.0"\n'
        "}\n"
    )
    assert found(text) == [("ZTG-TF-004", 3), ("ZTG-TF-004", 12), ("ZTG-TF-004", 19)]


# --- ZTG-TF-005 -------------------------------------------------------------------------------


def test_policy_document_that_allows_everything():
    text = (
        'data "aws_iam_policy_document" "admin" {\n'
        "  statement {\n"
        '    actions   = ["*"]\n'
        '    resources = ["*"]\n'
        "  }\n"
        "  statement {\n"
        '    effect    = "Deny"\n'
        '    actions   = ["*"]\n'
        '    resources = ["*"]\n'
        "  }\n"
        "  statement {\n"
        '    actions   = ["s3:GetObject"]\n'
        '    resources = ["*"]\n'
        "  }\n"
        "}\n"
    )
    assert found(text) == [("ZTG-TF-005", 3)]


def test_jsonencode_policy():
    text = (
        'resource "aws_iam_policy" "admin" {\n'
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [\n"
        '      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "*" },\n'
        '      { Effect = "Allow", Action = "*", Resource = ["arn:aws:s3:::logs"] },\n'
        '      { Effect = "Deny", Action = "*", Resource = "*" },\n'
        "      {\n"
        '        Effect   = "Allow"\n'
        '        Action   = "*"\n'
        '        Resource = "*"\n'
        "      },\n"
        "    ]\n"
        "  })\n"
        "}\n"
    )
    assert found(text) == [("ZTG-TF-005", 10)]


def test_heredoc_policy():
    text = (
        'resource "aws_iam_role_policy" "p" {\n'
        "  policy = <<EOF\n"
        "{\n"
        '  "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]\n'
        "}\n"
        "EOF\n"
        "}\n"
    )
    assert found(text) == [("ZTG-TF-005", 4)]
    assert found(text.replace('"Action": "*"', '"NotAction": "*"')) == []
    assert found(text.replace('"Action": "*"', '"Action": "s3:*"')) == []


def test_azure_role_that_allows_everything():
    text = (
        'resource "azurerm_role_definition" "custom" {\n'
        "  permissions {\n"
        '    actions     = ["*"]\n'
        "    not_actions = []\n"
        "  }\n"
        "}\n"
    )
    assert found(text) == [("ZTG-TF-005", 3)]
    assert found(text.replace('["*"]', '["Microsoft.Storage/*/read"]')) == []


# --- ZTG-SEC-046 ------------------------------------------------------------------------------


def secrets(text, name="variables.tf"):
    findings = SecretsDetector().scan(SourceFile(Path(name), text))
    return [(f.rule_id, f.line) for f in findings]


def test_secret_as_the_default_of_a_variable():
    text = 'variable "db_password" {\n  type    = string\n  default = "Wq8rT2zLp9xK"\n}\n'
    assert secrets(text) == [("ZTG-SEC-046", 3)]


@pytest.mark.parametrize(
    "text",
    [
        'variable "db_password" {\n  type      = string\n  sensitive = true\n}\n',
        'variable "db_password" {\n  default = ""\n}\n',
        'variable "token_ttl" {\n  default = "3600"\n}\n',
        'variable "secret_name" {\n  default = "${var.prefix}-db"\n}\n',
        'variable "region" {\n  default = "Wq8rT2zLp9xK"\n}\n',
    ],
)
def test_variables_that_are_not_secrets(text):
    assert secrets(text) == []


def test_only_in_terraform_files():
    text = 'variable "db_password" {\n  default = "Wq8rT2zLp9xK"\n}\n'
    assert "ZTG-SEC-046" not in [rule for rule, _ in secrets(text, "notes.txt")]
