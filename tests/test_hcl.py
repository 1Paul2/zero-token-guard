"""The small reader of HCL files (#161)."""

from zero_token_guard.detectors.hcl import Attribute, parse

TEXT = """\
# a comment { with a brace
terraform {
  required_version = ">= 1.5"
}

resource "aws_security_group" "web" {
  name        = "web-${var.env}"   // an interpolation
  description = "it has \\"quotes\\" and a # sign"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [
      "10.0.0.0/8",
      "0.0.0.0/0",
    ]
  }
  ingress { from_port = 443 }
  tags = { Name = "web", Team = "a}b" }
}

/* a block comment
resource "aws_s3_bucket" "hidden" {}
*/
data aws_caller_identity current {}

resource "aws_iam_policy" "p" {
  policy = <<-EOT
    {"Statement": [{"Effect": "Allow"}]}
  EOT
  count = var.enabled ? 1 : 0
}
"""


def test_blocks_and_labels():
    root = parse(TEXT)
    assert [(b.kind, b.labels, b.line) for b in root.blocks] == [
        ("terraform", (), 2),
        ("resource", ("aws_security_group", "web"), 6),
        ("data", ("aws_caller_identity", "current"), 25),
        ("resource", ("aws_iam_policy", "p"), 27),
    ]


def test_attributes():
    (group,) = parse(TEXT).resources("aws_security_group")
    assert group.get("name") == Attribute('"web-${var.env}"', 7)
    assert group.get("description").string() == 'it has \\"quotes\\" and a # sign'
    assert group.get("tags").line == 19 and group.get("tags").strings() == ["web", "a}b"]
    first, second = group.children("ingress")
    assert first.get("from_port").number() == 22
    assert first.get("cidr_blocks").strings() == ["10.0.0.0/8", "0.0.0.0/0"]
    assert first.get("cidr_blocks").line == 13
    assert second.get("from_port").number() == 443 and second.line == 18


def test_strings_with_interpolation_are_not_plain():
    assert Attribute('"web-${var.env}"', 1).strings() == []
    assert Attribute('"web-${var.env}"', 1).string() is None
    assert Attribute("var.port", 1).string() == "var.port"
    assert Attribute("var.port", 1).number() is None


def test_heredoc_and_expressions():
    (policy,) = parse(TEXT).resources("aws_iam_policy")
    assert '"Effect": "Allow"' in policy.get("policy").value
    assert policy.get("count").value == "var.enabled ? 1 : 0"
    assert policy.get("count").line == 31


def test_walk():
    kinds = [block.kind for block in parse(TEXT).walk()]
    assert kinds == ["", "terraform", "resource", "ingress", "ingress", "data", "resource"]


def test_text_that_is_not_hcl():
    root = parse('}}} = = "\n{ resource "x" "y" {\n  a = 1\n}\n<<<\n')
    assert root.get("a") is None or root.get("a").value == "1"


def test_an_unclosed_block_ends_the_file():
    (block,) = parse('resource "a" "b" {\n  x = [1,\n').blocks
    assert block.get("x").value == "[1,"


def test_deep_nesting_stops():
    root = parse("a {" * 200 + "}" * 200)
    assert sum(1 for _ in root.walk()) <= 70
