"""The rules for PHP, and the reader that follows its variables (#163)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import PhpRulesDetector, SourceFile
from zero_token_guard.detectors.languages.lexer import read
from zero_token_guard.detectors.languages.php import SYNTAX

SQL, XSS, COMMAND, UNSERIALIZE, INCLUDE = (f"ZTG-PHP-{n:03}" for n in range(1, 6))
PATH, SSRF, EVAL, TLS, PASSWORD = (f"ZTG-PHP-{n:03}" for n in range(6, 11))
REDIRECT, GUARDED, UPLOAD, XXE, TOKEN = (f"ZTG-PHP-{n:03}" for n in range(11, 16))


def scan(code, name="app.php"):
    return PhpRulesDetector().scan(SourceFile(Path(name), code))


def ids(code, name="app.php"):
    return [finding.rule_id for finding in scan("<?php\n" + code, name)]


# --- the reader -----------------------------------------------------------------------------


def test_comments_strings_and_values():
    source = "<?php // $a\n# $b\n/* $c */ $d = 'x $e'; $f = \"y {$g['k']} $h->i\";"
    code = read(source, SYNTAX)
    assert len(code.text) == len(code.code) == len(code.live) == len(source)
    assert "$a" not in code.text and "$b" not in code.text and "$c" not in code.text
    assert "$e" in code.text and "$e" not in code.live
    assert "{$g['k']}" in code.live and "$h->i" in code.live and "$g" not in code.code


def test_html_around_the_code():
    page = "<p>it's $_GET['a']</p>\n<?php $x = 1 ?>\n<b>\"</b>\n<?= $_GET['b'] ?>\n<i>'</i>"
    assert [(f.rule_id, f.line) for f in scan(page)] == [(XSS, 4)]


def test_heredoc():
    query = "$q = <<<SQL\nSELECT * FROM t WHERE a = '{$_GET['a']}'\nSQL;\n"
    assert ids(query) == [SQL]
    assert ids(query.replace("<<<SQL", "<<<'SQL'")) == []


@pytest.mark.parametrize("code", ["", "$a = 'never closed", "if (", "}})", '"{$a', "<<<X\nabc"])
def test_broken_files(code):
    assert ids(code) == []


# --- SQL ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'mysqli_query($db, "SELECT * FROM users WHERE id = " . $_GET["id"]);',
        "$id = $_GET['id'];\n$sql = \"SELECT * FROM users WHERE id = '$id'\";",
        "$id = trim($_POST['id'] ?? '');\n$pdo->query(\"DELETE FROM users WHERE id = $id\");",
        "$sql = 'SELECT * FROM t WHERE 1 = 1';\n$sql .= \" AND name = '\" . $_POST['n'] . \"'\";",
        "$sql = sprintf(\"SELECT * FROM t WHERE n = '%s'\", $_GET['n']);",
        "User::whereRaw(\"name = '\" . $request->input('name') . \"'\");",
        'DB::select("SELECT * FROM users WHERE id = " . request("id"));',
        "$wpdb->query(\"DELETE FROM {$wpdb->prefix}x WHERE id = {$_GET['id']}\");",
        "$pdo->query($_POST['sql']);",
        "function find($name) {\n"
        "  return mysqli_query($db, \"SELECT * FROM t WHERE n = '$name'\");\n}",
        "foreach ($_POST as $key => $value) {\n  $q = \"UPDATE t SET a = '$value'\";\n}",
        '$db->query("SELECT * FROM t ORDER BY " . $_GET["sort"]);',
    ],
)
def test_sql(code):
    assert ids(code) == [SQL]


@pytest.mark.parametrize(
    "code",
    [
        '$q = $db->prepare("SELECT * FROM users WHERE id = ?");\n$q->execute([$_GET["id"]]);',
        '$id = (int) $_GET["id"];\n$sql = "SELECT * FROM users WHERE id = $id";',
        '$id = $_GET["id"] + 0;\n$sql = "SELECT * FROM users WHERE id = $id";',
        '$id = intval($_GET["id"]);\n$sql = "SELECT * FROM users WHERE id = $id";',
        "$sql = sprintf('SELECT * FROM t WHERE i = %d', $_GET['i']);",
        "$sql = sprintf(\"SELECT * FROM t WHERE n = '%s'\", esc_sql($_GET['n']));",
        '$wpdb->get_var($wpdb->prepare("SELECT a FROM t WHERE id = %d", $_GET["id"]));',
        "if (!ctype_digit($_GET['id'])) exit;\n"
        "$sql = \"SELECT * FROM t WHERE id = {$_GET['id']}\";",
        'function find(int $id) {\n  return $db->query("SELECT * FROM t WHERE id = $id");\n}',
        'function count_all($table) {\n  return $db->query("SELECT COUNT(*) FROM $table");\n}',
        'throw new Exception("Select a user from the list: " . $_GET["id"]);',
        "$sql = 'SELECT * FROM users WHERE name = $name';",
        "User::whereRaw('name = ?', [$request->input('name')]);",
    ],
)
def test_safe_sql(code):
    assert ids(code) == []


def test_parameters_in_the_tests_of_a_project():
    code = "function add($name) {\n  $db->query(\"INSERT INTO t VALUES ('$name')\");\n}"
    assert ids(code) == [SQL]
    assert ids(code, "tests/UserTest.php") == []


def test_functions_do_not_share_variables():
    code = (
        "function a() { $id = $_GET['id']; return $id; }\n"
        'function b() { $id = next_id(); return $db->query("SELECT a FROM t WHERE id = $id"); }'
    )
    assert ids(code) == []
    closure = (
        "$id = $_GET['id'];\n"
        '$f = function () use ($id) { return $db->query("SELECT a FROM t WHERE id = $id"); };'
    )
    assert ids(closure) == [SQL]


def test_check_of_a_value_that_comes_from_it():
    code = (
        "$next = $_GET['next'];\n$parts = parse_url($next);\n"
        "if (!in_array($parts['host'], $hosts)) exit;\nheader('Location: ' . $next);"
    )
    assert ids(code) == []
    assert ids(code.replace("if (!in_array", "log(in_array")) == [REDIRECT]


# --- the other rules ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ('echo "Hi " . $_GET["name"];', XSS),
        ("echo isset($_GET['a']) ? $_GET['a'] : '';", XSS),
        ("print $_SERVER['PHP_SELF'];", XSS),
        ("printf('Hi %s', $_GET['name']);", XSS),
        ("$html .= '<p>Hello ' . $_GET['name'] . '</p>';", XSS),
        ('exec("convert " . $_GET["file"]);', COMMAND),
        ("$list = `ls {$_GET['folder']}`;", COMMAND),
        ('function show($file) {\n  exec("convert $file out.png");\n}', COMMAND),
        ("$a = unserialize($_COOKIE['a']);", UNSERIALIZE),
        ("require_once('pages/' . $_GET['p']);", INCLUDE),
        ("unlink('files/' . $_POST['name']);", PATH),
        ("curl_setopt($c, CURLOPT_URL, $_GET['url']);", SSRF),
        ("$answer = Http::withToken($t)->get($request->input('url'));", SSRF),
        ('$client->request("GET", "https://" . $_GET["host"]);', SSRF),
        ("eval($_POST['code']);", EVAL),
        ("$_GET['action']();", EVAL),
        ("call_user_func($_GET['action']);", EVAL),
        ("$client = new Client(['verify' => false]);", TLS),
        ("Http::withoutVerifying()->get($address);", TLS),
        ("$hash = hash('sha256', $salt . $password);", PASSWORD),
        ("wp_redirect($_GET['to']);", REDIRECT),
        ("return redirect($request->input('next'));", REDIRECT),
        ("$file = $_FILES['a']['name'];\nmove_uploaded_file($tmp, 'up/' . $file);", UPLOAD),
        ("$doc->loadXML($xml, LIBXML_NOENT);", XXE),
        ("$this->reset_token = md5(mt_rand());", TOKEN),
    ],
)
def test_dangerous(code, rule):
    assert ids(code) == [rule]


@pytest.mark.parametrize(
    "code",
    [
        'echo "Hi " . htmlspecialchars($_GET["name"], ENT_QUOTES);',
        "echo $_GET['a'] == 'b' ? 'x' : 'y';",
        "echo json_encode($_GET);",
        "echo $block->render($_GET['preview']);",
        'exec("convert " . escapeshellarg($_GET["file"]));',
        "function run($command) {\n  exec($command);\n}",
        "$pdo->exec('DELETE FROM sessions');",
        "$a = unserialize($_COOKIE['a'], ['allowed_classes' => false]);",
        "if (in_array($_GET['p'], $pages)) {\n  include $_GET['p'] . '.php';\n}",
        "include $pages[$_GET['p']];",
        "readfile('files/' . basename($_GET['name']));",
        "$data = file_get_contents('https://api.example.com/users/' . $_GET['id']);",
        "curl_init('https://api.example.com/users/' . $_GET['id']);",
        "curl_init($this->api . '/users/' . $_GET['id']);",
        "header('Location: /search?q=' . $_GET['q']);",
        "header('X-Page: ' . $_GET['q']);",
        "$key = md5($file);",
        "$color = rand(0, 255);",
        "$hash = sha1($password);\n$found = pwned_api(substr($hash, 0, 5));",
    ],
)
def test_safe(code):
    assert ids(code) == []


def test_settings_of_the_tests_of_a_project():
    assert ids("$c = new Client(['verify' => false]);", "tests/ClientTest.php") == []


def test_line_of_the_finding():
    code = "<?php\n\n$a = 1;\n\nsystem('ls ' . $_GET['d']);\n"
    assert [(f.rule_id, f.line) for f in scan(code)] == [(COMMAND, 5)]


def test_large_file_is_fast():
    import time

    line = '$name = h($_GET[\'name\']); echo "<p>$name</p>"; $sql = "SELECT a FROM t";\n'
    start = time.perf_counter()
    assert ids(line * 3000) == []
    assert time.perf_counter() - start < 5
