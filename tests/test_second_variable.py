"""Input of the request kept in a second variable of JavaScript (#260)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, SourceFile

PATH, SSRF = "ZTG-JS-008", "ZTG-JS-009"
IMPORTS = 'const fs = require("fs");\nconst path = require("path");\n'


def ids(code, name="app.js"):
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path(name), code))]


def route(body, name="app.js"):
    start = 'app.get("/f", async (req, res) => {\n  const { name, url, id } = req.query;\n'
    return ids(f"{IMPORTS}{start}{body}\n}});\n", name)


@pytest.mark.parametrize(
    "body",
    [
        "const full = path.join(FOLDER, name);\nres.send(fs.readFileSync(full));",
        "const full = path.join(\n  FOLDER,\n  name,\n);\nres.send(fs.readFileSync(full));",
        "const full = `${FOLDER}/${name}`;\nfs.unlinkSync(full);",
        "const full = FOLDER + '/' + name.trim();\nres.sendFile(full);",
        "const full = path.join(FOLDER, decodeURIComponent(name));\nres.sendFile(full);",
        "const a = name + '.txt';\nconst b = FOLDER + a;\n"
        "const c = path.resolve(b);\nres.sendFile(c);",
    ],
)
def test_path_in_a_second_variable(body):
    assert route(body) == [PATH]


def test_type_of_the_second_variable():
    body = "const full: string = path.join(FOLDER, name);\nfs.readFileSync(full);"
    assert route(body, "app.ts") == [PATH]


@pytest.mark.parametrize(
    "body",
    [
        "const full = path.resolve(FOLDER, name);\n"
        "if (!full.startsWith(FOLDER + path.sep)) return;\nfs.readFileSync(full);",
        "const full = path.resolve(FOLDER, name);\nconst rest = path.relative(FOLDER, full);\n"
        "if (rest.startsWith('..')) return;\nfs.readFileSync(full);",
        "const full = path.resolve(FOLDER, name);\n"
        "if (!isInside(FOLDER, full)) return;\nfs.readFileSync(full);",
        "if (!ALLOWED.includes(name)) return;\n"
        "const full = path.join(FOLDER, name);\nfs.readFileSync(full);",
        "const full = path.join(FOLDER, path.basename(name));\nfs.readFileSync(full);",
        "const full = findFile(name);\nfs.readFileSync(full);",
        "const full = path.join(FOLDER, makeId() + name.length);\nfs.writeFileSync(full, '');",
        "const full = ALLOWED.includes(name) ? path.join(FOLDER, name) : HOME;\n"
        "fs.readFileSync(full);",
    ],
)
def test_checked_path(body):
    assert route(body) == []


@pytest.mark.parametrize(
    "body",
    [
        "const target = new URL(url);\nawait fetch(target);",
        "const target = `https://${name}/status`;\nawait fetch(target);",
        "const target = url + '/status';\nawait axios.get(target);",
        "const target = url + '/status';\nawait axios({ method: 'get', url: target });",
        "await axios({ method: 'get', url });",
    ],
)
def test_address_in_a_second_variable(body):
    assert route(body) == [SSRF]


@pytest.mark.parametrize(
    "body",
    [
        "const target = `${API}/users/${id}`;\nawait fetch(target);",
        "const target = API + '/users/' + id;\nawait fetch(target);",
        "const target = new URL('/users/' + id, API);\nawait fetch(target);",
        "const target = `https://api.example.com/users/${id}`;\nawait fetch(target);",
        "const target = `/api/users/${id}`;\nawait fetch(target);",
        "await fetch(`/api/users/${id}`);",
        "const target = new URL(url);\nif (!HOSTS.has(target.hostname)) return;\n"
        "await fetch(target);",
        "const form = { name };\nawait axios({ url: API, data: form });",
        "if (!isAuthorizedServer(url)) return;\nconst target = `${url}/token`;\n"
        "await fetch(target);",
    ],
)
def test_address_with_a_known_server(body):
    assert route(body) == []


def test_another_function_with_the_same_names():
    code = (
        IMPORTS + "app.get('/a', (req, res) => {\n  const { name } = req.query;\n"
        "  const full = path.join(FOLDER, name);\n  res.json({ full });\n});\n"
        "function load(name) {\n  const full = path.join(FOLDER, name);\n"
        "  return fs.readFileSync(full);\n}\n"
    )
    assert ids(code) == []


def test_value_of_the_program_found_with_the_input():
    body = (
        "const user = users.get(req.cookies.token);\n"
        "const full = `${FOLDER}/${user.id}.png`;\nfs.writeFileSync(full, image);"
    )
    assert route(body) == []


def test_second_variable_given_to_a_function():
    body = (
        "const full = path.join(FOLDER, name);\nres.send(load(full));\n});\n"
        "function load(file) {\n  return fs.readFileSync(file);\n}\napp.get('/', () => {"
    )
    assert route(body) == [PATH]


def test_argument_of_an_ai_tool():
    code = (
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'import fs from "fs";\n'
        'server.tool("read", { name: z.string() }, async ({ name }) => {\n'
        "  const full = path.join(FOLDER, name);\n  return load(full);\n});\n"
        "function load(file) {\n  return fs.readFileSync(file);\n}\n"
    )
    assert ids(code, "server.ts") == [PATH]
    assert ids(code.replace("load(full)", "fs.readFileSync(full)"), "server.ts") == [PATH]
