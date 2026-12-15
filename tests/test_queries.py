"""LDAP and XPath searches and CSV files built with input (#213)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, PythonRulesDetector, SourceFile

VIEW = "from flask import request\ndef view(conn, tree, out):\n    name = request.args['name']\n"


def python(body, imports="import csv, ldap\nfrom lxml import etree\n"):
    code = imports + VIEW + f"    {body}\n"
    return [f.rule_id for f in PythonRulesDetector().scan(SourceFile(Path("app.py"), code))]


def js(body, start="import ldap from 'ldapjs';\n"):
    code = f"{start}app.get('/', (req, res) => {{\n  {body}\n}});"
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path("app.js"), code))]


@pytest.mark.parametrize(
    "body",
    [
        "conn.search('dc=x', f'(uid={name})')",
        "conn.search(search_base='dc=x', search_filter='(uid=' + name + ')')",
        "conn.search_s('dc=x', ldap.SCOPE_SUBTREE, '(uid=%s)' % name)",
        "conn.search_ext_s('dc=x', 2, filterstr='(uid={})'.format(name))",
    ],
)
def test_ldap(body):
    assert python(body) == ["ZTG-PY-048"]
    assert python(body.replace("name", "ldap.filter.escape_filter_chars(name)")) == []


def test_other_searches_are_not_ldap():
    assert python("index.search('notes', f'title:{name}')", "import whoosh\n") == []
    assert python("conn.search('dc=x', '(uid=me)')") == []


@pytest.mark.parametrize(
    "body",
    [
        "tree.xpath(f'//user[@name=\"{name}\"]')",
        "tree.xpath('//user[@name=\"' + name + '\"]')",
        "etree.XPath('//user[@name=\"%s\"]' % name)",
        "tree.findall(f'./user[@name=\"{name}\"]')",
    ],
)
def test_xpath(body):
    assert python(body) == ["ZTG-PY-049"]


@pytest.mark.parametrize(
    "body",
    [
        "tree.xpath('//user[@name=$name]', name=name)",
        "tree.xpath(PATHS[name])",
        "text.find(name)",
        "tree.xpath(f'//user[{int(name)}]')",
    ],
)
def test_xpath_not_reported(body):
    assert python(body) == []


@pytest.mark.parametrize(
    "body",
    [
        "csv.writer(out).writerow([1, name])",
        "csv.writer(out).writerows([[1, name]])",
        "csv.DictWriter(out, F).writerow({'name': name})",
    ],
)
def test_csv(body):
    assert python(body) == ["ZTG-PY-050"]
    assert python(body.replace("name]", "clean(name)]").replace("name}", "clean(name)}")) == []


def test_csv_without_input():
    assert python("csv.writer(out).writerow(['name', total])") == []


@pytest.mark.parametrize(
    "body",
    [
        "client.search(B, { filter: `(uid=${req.query.name})` }, done);",
        "client.search(B, { filter: '(uid=' + req.query.name + ')', scope: 'sub' }, done);",
        "const filter = `(uid=${req.query.name})`;\n  client.search(B, { scope: 1, filter }, f);",
        "const { name } = req.query;\n  client.search(B, { filter: `(uid=${name})` }, done);",
    ],
)
def test_js_ldap(body):
    assert js(body) == ["ZTG-JS-050"]
    assert js(body, "import x from 'other';\n") == []


@pytest.mark.parametrize(
    "body",
    [
        "client.search(B, { filter: `(uid=${escapeFilter(req.query.name)})` }, done);",
        "client.search(B, { filter: '(uid=me)' }, done);",
        "client.search(B, { filter: FILTERS[req.query.name] }, done);",
        "const found = people.filter((p) => p.name === req.query.name);",
    ],
)
def test_js_ldap_not_reported(body):
    assert js(body) == []
