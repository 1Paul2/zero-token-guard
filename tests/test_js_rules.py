"""JavaScript/TypeScript rules (issue #19). Examples per rule live in tests/rules/ (#21)."""

import io
import json
from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, SourceFile, default_detectors
from zero_token_guard.detectors.common.views import Views
from zero_token_guard.detectors.javascript.lexer import tokenize
from zero_token_guard.hook import main
from zero_token_guard.rules import all_rules


def ids(code, name="app.js"):
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path(name), code))]


def test_enabled_by_default_for_js_and_ts():
    assert any(isinstance(d, JavaScriptRulesDetector) for d in default_detectors())
    for name in ["a.js", "a.jsx", "a.ts", "a.tsx", "a.mjs", "a.cjs", "a.mts", "a.cts", "A.JS"]:
        assert JavaScriptRulesDetector().handles(Path(name))
    assert not JavaScriptRulesDetector().handles(Path("a.py"))


def test_every_rule_has_full_metadata():
    rules = [rule for rule in all_rules() if rule.detector == "javascript"]
    assert [rule.rule_id for rule in rules] == [f"ZTG-JS-{n:03d}" for n in range(1, 54)]
    assert all(rule.problems() == [] for rule in rules)


# --- lexer ----------------------------------------------------------------------------------


def kinds(code):
    return [(t.kind, code[t.start : t.end]) for t in tokenize(code)]


def test_lexer_finds_comments_strings_templates_and_regexes():
    code = "a = 'x'; // c\nb = `t ${y + `n`} u`; /* d */ r = /\\/\\//g; q = a / b / c;"
    assert kinds(code) == [
        ("string", "'x'"),
        ("comment", "// c"),
        ("template", "`t ${y + `n`} u`"),
        ("comment", "/* d */"),
        ("regex", "/\\/\\//g"),
    ]


def test_urls_in_strings_are_not_comments():
    assert kinds('u = "http://x.org"; eval(u)') == [("string", '"http://x.org"')]


def test_regex_after_return_and_division_after_a_name():
    assert kinds("return /a'b/.test(s)") == [("regex", "/a'b/")]
    assert kinds("x = total / count / 2") == []


def test_views_keep_offsets():
    code = "eval(x) // eval(y)\ns = 'eval(z)'"
    views = Views.of(code, tokenize(code))
    assert len(views.code) == len(views.text) == len(code)
    assert views.code.count("eval") == 1
    assert views.text.count("eval") == 2


# --- ZTG-JS-001 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    ["eval(input)", "eval(`${a} + ${b}`)", "const f = new Function('a', body)", "eval ( x )"],
)
def test_eval_on_input(code):
    assert ids(code) == ["ZTG-JS-001"]


@pytest.mark.parametrize(
    "code",
    [
        "eval('1 + 1')",
        "eval(`2 * 3`)",
        "// eval(input)",
        "/* eval(input) */",
        "msg = 'eval(input)'",
        "model.eval(input)",
        "myeval(input)",
        "new FunctionCall(x)",
    ],
)
def test_eval_lookalikes(code):
    assert ids(code) == []


# --- ZTG-JS-002 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "el.innerHTML = html;",
        "el.innerHTML += `<li>${item}</li>`;",
        "el.outerHTML = '<b>' + name + '</b>';",
        "el.insertAdjacentHTML('beforeend', row);",
        "document.write(message);",
        "<div dangerouslySetInnerHTML={{ __html: body }} />",
        "frame.srcdoc = page;",
        "$('#a').html(name);",
        "jQuery('#a').empty().html(`<b>${name}</b>`);",
        "$box.html(comment.text);",
        "$.getJSON('/c', (c) => $('#c').html(c.text));",
        "$('ul').append('<li>' + name + '</li>');",
        "$(list).prepend(`<li>${item.name}</li>`);",
        "app.get('/', (req, res) => { res.send(`<h1>Hi ${req.query.name}</h1>`); });",
        "app.get('/', (req, res) => { res.status(404).send('<p>No ' + req.params.id + '</p>'); });",
        "const { name } = req.body;\nres.send(`<h1>Hi ${name}</h1>`);",
        "const page = `<h1>Hi ${req.query.name}</h1>`;\nres.end(page);",
    ],
)
def test_html_from_variables(code):
    assert ids(code, "app.jsx") == ["ZTG-JS-002"]


@pytest.mark.parametrize(
    "code",
    [
        "el.innerHTML = '';",
        "el.innerHTML = '<p>Loading</p>';",
        "el.innerHTML = `<p>static</p>`;",
        "el.innerHTML = DOMPurify.sanitize(html);",
        "el.innerHTML = purify.sanitize(html);",
        "if (el.innerHTML === html) {}",
        "el.textContent = html;",
        "el.insertAdjacentHTML('beforeend', '<hr>');",
        "<div dangerouslySetInnerHTML={{ __html: '<br>' }} />",
        "frame.srcdoc = '<p>Loading</p>';",
        "$('#a').text(name);",
        "$('#a').html('');",
        "$('#a').html('<p>Loading</p>');",
        "const old = $('#a').html();",
        "$('#a').html(DOMPurify.sanitize(name));",
        "$('#a').html(escapeHtml(name));",
        "$('#a').html(function (i, old) { return old; });",
        "$('ul').append(item);",  # an element, not a text
        "$('ul').append('<li>one</li>');",
        "$('#a').before('total: ' + total);",  # no tags: plain text
        "c.html(page);",  # not jQuery
        "res.send(`Hi ${req.query.name}`.length);",
        "res.send(`<h1>Hi ${escapeHtml(req.query.name)}</h1>`);",
        "res.send(`<h1>${title}</h1>`);",  # not from the request
        "res.type('text/plain').send(`<b> ${req.query.name}`);",
        "res.json({ html: `<b>${req.query.name}</b>` });",
        "const page = `<h1>${title}</h1>`;\nres.send(page);",
        "res.send(page);",
    ],
)
def test_safe_html(code):
    assert ids(code, "app.jsx") == []


def test_link_to_an_address_written_by_a_user():
    found = JavaScriptRulesDetector().scan(
        SourceFile(Path("a.jsx"), "<a href={user.website}>Site</a>")
    )
    # Medium, so it is not reported by default: React 19 blocks `javascript:` addresses.
    assert [(f.rule_id, f.severity.name) for f in found] == [("ZTG-JS-010", "MEDIUM")]


@pytest.mark.parametrize(
    "code",
    [
        "<a href='/home'>Home</a>",
        "<a href={item.url}>Item</a>",  # too common to say who wrote it
        "<a href={safeUrl(user.website)}>Site</a>",
        "<a href={`/users/${user.id}`}>User</a>",
    ],
)
def test_other_links(code):
    assert ids(code, "a.jsx") == []


# --- ZTG-JS-003 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const cp = require('child_process');\ncp.exec(`ls ${dir}`);",
        "const { exec } = require('child_process');\nexec('rm -rf ' + dir);",
        "import { execSync as run } from 'node:child_process';\nrun(`du ${dir}`);",
        "import * as cp from 'child_process';\ncp.execSync(`cat ${f}`);",
        "require('child_process').exec(`ls ${dir}`);",
    ],
)
def test_exec_with_built_command(code):
    assert ids(code) == ["ZTG-JS-003"]


@pytest.mark.parametrize(
    "code",
    [
        "const cp = require('child_process');\ncp.exec('git status');",
        "const cp = require('child_process');\ncp.execFile('ls', [dir]);",
        "const m = /a(b)/.exec(`x${y}`);",
        "exec(`ls ${dir}`);",  # no child_process import: could be anything
        "db.exec(`ls ${dir}`);",
    ],
)
def test_exec_lookalikes(code):
    assert ids(code) == []


CHILD = "const { spawn, execFile, spawnSync } = require('child_process');\n"


@pytest.mark.parametrize(
    "code",
    [
        CHILD + "spawn('ls ' + dir, { shell: true });",
        CHILD + "spawn(`ls ${dir}`, { shell: '/bin/bash' });",
        CHILD + "spawn('npm', ['run', name], { stdio: 'inherit', shell: true });",
        CHILD + "spawnSync('git', ['log', `--author=${req.query.author}`], { shell: true });",
        CHILD + "execFile('ls', [options.dir], { shell: true }, done);",
        CHILD + "spawn('sh', ['-c', 'ls ' + dir]);",
        CHILD + "spawn('/bin/bash', ['-lc', `ls ${dir}`], { cwd });",
        CHILD + "spawn('cmd.exe', ['/d', '/s', '/c', `dir ${dir}`]);",
        CHILD + "execFile('powershell', ['-NoProfile', '-Command', 'Get-Item ' + name]);",
        "import cp from 'node:child_process';\ncp.spawn('bash', ['-c', `ls ${dir}`]);",
        "import { execa } from 'execa';\nawait execa(`ls ${dir}`, { shell: true });",
        "import { $ } from 'bun';\nawait $`ls ${{ raw: dir }}`;",
    ],
)
def test_shell_started_through_another_function(code):
    assert ids(code) == ["ZTG-JS-003"]


@pytest.mark.parametrize(
    "code",
    [
        CHILD + "spawn('ls', ['--', dir]);",
        CHILD + "spawn('ls', ['--', dir], { shell: false });",
        CHILD + "spawn('npm run build', { shell: true });",
        CHILD + "spawn('npm', ['run', 'build'], { shell: true });",
        CHILD + "spawn('npm', ['run', SCRIPT], { shell: true });",  # a constant
        CHILD + "spawn('npm', ['install', name], { shell: process.platform === 'win32' });",
        CHILD + "spawn('sh', ['-c', 'ls -la']);",
        CHILD + "spawn('sh', ['-c', 'ls -- \"$1\"', 'sh', dir]);",  # the safe way to pass a value
        CHILD + "spawn('sh', ['script.sh', 'a ' + dir]);",  # a file, not a text to run
        CHILD + "spawn('node', ['-c', 'x ' + dir]);",
        CHILD + "spawn();",
        "pool.spawn('ls ' + dir, { shell: true });",  # no child_process
        "import { $ } from 'bun';\nawait $`ls ${dir}`;",  # Bun escapes it
        "import { $ } from 'bun';\nawait $`ls ${{ raw: '*.ts' }}`;",
    ],
)
def test_programs_without_a_shell(code):
    assert ids(code) == []


# --- ZTG-JS-004 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "db.query(`SELECT * FROM users WHERE id = ${id}`)",
        "const q = `select name from users where id = ${id}`;",
        "db.run(`INSERT INTO logs (msg) VALUES ('${msg}')`)",
        "db.query(`UPDATE users SET name = '${name}' WHERE id = 1`)",
        "db.query(`DELETE FROM t WHERE id = ${id}`)",
        "prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = ${a}`)",
    ],
)
def test_sql_in_template(code):
    assert ids(code, "db.ts") == ["ZTG-JS-004"]


@pytest.mark.parametrize(
    "code",
    [
        "db.query('SELECT * FROM users WHERE id = $1', [id])",
        "db.query(sql`SELECT * FROM users WHERE id = ${id}`)",
        "prisma.$queryRaw`SELECT * FROM t WHERE a = ${a}`",
        "db.query(`SELECT * FROM users`)",
        "label = `Select an option from ${list}`",
        "msg = `Update available, set ${version}`",
    ],
)
def test_safe_sql(code):
    assert ids(code, "db.ts") == []


@pytest.mark.parametrize(
    "code",
    [
        'db.query("SELECT * FROM users WHERE id = " + req.params.id);',
        """pool.query("SELECT * FROM users WHERE name = '" + name + "'")""",
        "db.query('SELECT ' + columns + ' FROM users')",
        "db.query('SELECT * FROM users ' +\n  'WHERE id = ' + id)",
        "db.query('SELECT * FROM users ' +\n  `WHERE id = ${id}`)",
        "const sql = 'DELETE FROM users WHERE id = ' + id;\ndb.query(sql);",
        "const q = { text: 'SELECT * FROM users WHERE id = ' + id };",
        "db.query('SELECT * FROM users WHERE name = ' + name.trim())",
        "db.query('select * from users where id = ' + id)",
    ],
)
def test_sql_joined_with_plus(code):
    assert ids(code, "db.ts") == ["ZTG-JS-004"]


@pytest.mark.parametrize(
    "code",
    [
        "let sql = 'SELECT * FROM users';\nsql += ' WHERE id = ' + id;",
        "let sql = 'SELECT * FROM users';\nsql += ` WHERE id = ${id}`;",
        "let sql = 'SELECT * FROM users';\nsql = sql + ' WHERE id = ' + id;",
        "let sql: string = 'SELECT * FROM users';\nif (id) {\n  sql += ' WHERE id = ' + id;\n}",
    ],
)
def test_sql_added_later(code):
    assert ids(code, "db.ts") == ["ZTG-JS-004"]


def test_added_sql_is_reported_on_its_own_line():
    code = "let sql = 'SELECT * FROM t';\nsql += ' WHERE a = 1';\nsql += ' AND b = ' + b;\n"
    (finding,) = JavaScriptRulesDetector().scan(SourceFile(Path("db.ts"), code))
    assert finding.line == 3


@pytest.mark.parametrize(
    "code",
    [
        # constant texts, joined to fit the line
        "db.query('SELECT id, name ' +\n  'FROM users WHERE id = ?', [id])",
        "db.query('SELECT * FROM users WHERE id = ?' + ' LIMIT 10', [id])",
        # constants and numbers
        "db.query('SELECT * FROM ' + USERS_TABLE + ' WHERE id = ?', [id])",
        "db.query('SELECT * FROM ' + tables.USERS + ' WHERE id = ?', [id])",
        "db.query('SELECT * FROM users LIMIT ' + Number(limit))",
        "db.query('SELECT * FROM users ORDER BY id ' + (desc ? 'DESC' : 'ASC'))",
        # placeholders, numbered or repeated
        "db.query('SELECT * FROM users WHERE id = $' + values.length, values)",
        "db.query(`SELECT * FROM users WHERE id = $${values.length}`, values)",
        "db.query('SELECT * FROM users WHERE id IN (' + ids.map(() => '?').join(',') + ')', ids)",
        "db.query('SELECT * FROM users WHERE id IN (' + placeholders + ')', ids)",
        "db.query('INSERT INTO users VALUES (' + '?, '.repeat(n) + '?)', row)",
        "let sql = 'SELECT * FROM users';\nsql += ' WHERE id = ?';",
        "let sql = 'SELECT * FROM users';\nsql += ` AND id = $${values.length}`;",
        # escaped by the driver
        "db.query('SELECT * FROM users WHERE id = ' + mysql.escape(id))",
        "db.query('SELECT * FROM users ORDER BY ' + pool.escapeId(column))",
        # text for people
        "throw new Error('DELETE FROM users failed: ' + reason);",
        "console.log('SELECT * FROM users took ' + ms);",
        "label.textContent = 'Update the settings of ' + name;",
        "label.textContent = 'Select an option from ' + list;",
        # other variables with the same ending
        "let sql = 'SELECT * FROM users';\nlog.sql += 'id = ' + id;\nmysql += 'a' + b;",
    ],
)
def test_safe_sql_joined_with_plus(code):
    assert ids(code, "db.ts") == []


# --- ZTG-JS-005 -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "new https.Agent({ rejectUnauthorized: false })",
        "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
        "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;",
    ],
)
def test_tls_off(code):
    assert ids(code) == ["ZTG-JS-005"]


@pytest.mark.parametrize(
    "code", ["new https.Agent({ rejectUnauthorized: true })", "// rejectUnauthorized: false"]
)
def test_tls_on(code):
    assert ids(code) == []


# --- output ---------------------------------------------------------------------------------


def test_one_finding_per_rule_and_line():
    assert ids("el.innerHTML = a; el.innerHTML = b;") == ["ZTG-JS-002"]


# --- ZTG-JS-006 secret written to a log (#46) -----------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'console.log("login", user, password);',
        "console.log(`token=${token}`);",
        "logger.info('key ' + process.env.API_KEY);",
        "this.logger.warn({ password });",
        "log.debug('body', req.body.password);",
        "console.error('auth', user?.accessToken);",
        "auditLogger.info({ user, secret: config.clientSecret });",
    ],
)
def test_secret_in_log_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-006"]


@pytest.mark.parametrize(
    "code",
    [
        "console.log('length', token.length);",
        "console.log('masked', mask(token));",  # hidden by a call
        "console.log('start', token.slice(0, 4));",
        "console.log({ password: '***' });",  # the key names it, the value is safe
        "console.log('hash', passwordHash);",  # the last word decides
        "console.log('tokens', tokens);",
        "console.log('password changed for', user.name);",
        "// console.log(password);",
        "const msg = 'console.log(password)';",
        "dialog.info(password);",  # not a logger
    ],
)
def test_secret_in_log_not_reported(code):
    assert ids(code + "\n") == []


def test_secret_in_log_across_lines():
    code = "logger.info(\n  'login',\n  password,\n);\n"
    [finding] = JavaScriptRulesDetector().scan(SourceFile(Path("a.js"), code))
    assert (finding.rule_id, finding.line) == ("ZTG-JS-006", 1)


# --- ZTG-JS-007 error details sent to the client (#46) --------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "res.status(500).send(err.stack);",
        "res.status(500).json({ error: err.message, stack: err.stack });",
        "response.end(error.stack);",
        "reply.send({ trace: e.stack });",
        # Found while recording the demo (#106): a longer chain over several lines.
        "res.status(status)\n  .type('text/plain')\n  .send(\n    `Error: ${err.message}\\n` +\n"
        "    `${err.stack || ''}`\n  );",
        "res.set('X-Id', id).status(500).json({ stack: err.stack });",
    ],
)
def test_stack_to_client_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-007"]


@pytest.mark.parametrize(
    "code",
    [
        "res.status(500).json({ error: 'internal error' });",
        "logger.error(err.stack); res.status(500).send('error');",  # logged on the server
        "res.send(stack);",  # a variable named stack, not an error's
        "res.json({ error: err.message });",
        "res.status(500)\n  .type('text/plain')\n  .send('Something went wrong');",
    ],
)
def test_stack_to_client_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-008 path traversal (#47) --------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "res.sendFile(req.query.file);",
        "res.download(path.join(__dirname, 'uploads', req.params.name));",
        "fs.readFile(`./data/${req.query.name}`, cb);",
        "const file = req.query.file;\nres.sendFile(file);",
        "const { name } = req.body;\nfs.unlinkSync(path.join(UPLOADS, name));",
        "await fs.promises.writeFile(dir + '/' + req.body.filename, data);",
    ],
)
def test_path_traversal_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-008"]


@pytest.mark.parametrize(
    "code",
    [
        "res.sendFile(req.params.name, { root: PUBLIC_DIR });",  # Express keeps it in the folder
        "res.sendFile(path.join(UPLOADS, path.basename(req.query.file)));",
        "const file = path.basename(req.query.file);\nres.sendFile(path.join(UPLOADS, file));",
        "res.sendFile(FILES[req.params.id]);",  # picks from a fixed set
        "const { id } = req.params;\nres.sendFile(FILES[id]);",
        "fs.readFile(path.join(__dirname, 'index.html'), cb);",
        "res.sendFile(file);",
        "// res.sendFile(req.query.file);",
    ],
)
def test_path_traversal_not_reported(code):
    assert ids(code + "\n") == []


ALLOWED_ID = "const ID = /^[A-Za-z0-9_-]+$/;\n"
SEND_ID = "res.sendFile(path.join(REPORTS, `${id}.txt`));"


@pytest.mark.parametrize(
    "code",
    [
        # Found while recording the demo (#106): the id was already checked.
        ALLOWED_ID
        + "const id = req.params.id;\nif (!ID.test(id)) return res.sendStatus(400);\n"
        + SEND_ID,
        "const id = req.params.id;\nif (!/^[a-z0-9]+$/i.test(id)) {\n  return res.end();\n}\n"
        + SEND_ID,
        "if (!/^\\d+$/.test(req.params.id)) return res.end();\n"
        "res.sendFile(path.join(DIR, req.params.id + '.txt'));",
        "const ID = /^[\\w-]{1,40}$/;\nconst { id } = req.params;\nif (!ID.test(id)) return;\n"
        + SEND_ID,
    ],
)
def test_path_checked_with_an_allow_list_not_reported(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize(
    "regex",
    [
        "/^[\\w.-]+$/",  # allows `..`
        "/^.+$/",  # anything
        "/[a-z0-9]+/",  # not anchored: `../x` contains letters
        "/^[a-z0-9]+/",  # anchored at the start only
        "/^[^/]+$/",  # a negated class still allows `..`
        "/^[a-z\\/]+$/",  # allows `/`
        "/^[a-z\\\\]+$/",  # allows `\`
        "/^\\S+$/",  # any non-space character
    ],
)
def test_path_checked_with_a_weak_regex_still_reported(regex):
    code = f"const id = req.params.id;\nif (!{regex}.test(id)) return;\n" + SEND_ID
    assert ids(code + "\n") == ["ZTG-JS-008"]


def test_checking_another_value_does_not_count():
    code = (
        ALLOWED_ID + "const id = req.params.id;\nconst kind = req.query.kind;\n"
        "if (!ID.test(kind)) return;\n" + SEND_ID
    )
    assert ids(code + "\n") == ["ZTG-JS-008"]


# --- ZTG-JS-009 server-side request forgery (#47) -------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const r = await fetch(req.query.url);",
        "axios.get(req.body.webhook).then(done);",
        "const { target } = req.query;\nhttps.get(target, onResponse);",
        "got(`${req.query.base}/api/users`);",
        "axios({ url: req.body.url, method: 'get' });",
    ],
)
def test_ssrf_reported(code):
    assert ids(code + "\n") == ["ZTG-JS-009"]


@pytest.mark.parametrize(
    "code",
    [
        # the scheme and host are fixed: only the path or the query changes
        "fetch(`https://api.example.com/users/${req.params.id}`);",
        "const url = `https://api.example.com/users/${req.params.id}`;\nfetch(url);",
        "fetch('https://api.example.com/u/' + req.params.id);",
        "axios.get('https://api.example.com/search', { params: { q: req.query.q } });",
        "fetch(ALLOWED[req.query.site]);",  # picks from a fixed set
        "fetch(url);",
    ],
)
def test_ssrf_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-011 passwords with a fast hash (#133) -------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "crypto.createHash('md5').update(password).digest('hex');",
        "createHash('sha256').update(salt + req.body.password).digest('hex');",
        "crypto.createHash('sha512').update(`${salt}${user.password}`).digest('hex');",
        "const hash = crypto.createHash('sha1');\nhash.update(password);",
        "const stored = md5(password);",
        "const stored = CryptoJS.SHA256(password).toString();",
        "await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password));",
        "const stored = await bcrypt.hash(password, 5);",
        "const ROUNDS = 4;\nconst stored = bcrypt.hashSync(password, ROUNDS);",
        "const salt = await bcrypt.genSalt(8);",
        "crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512');",
    ],
)
def test_password_with_a_fast_hash(code):
    assert ids(code + "\n") == ["ZTG-JS-011"]


@pytest.mark.parametrize(
    "code",
    [
        "crypto.createHash('md5').update(body).digest('hex');",
        "crypto.createHash('sha256').update(token).digest('hex');",  # a long random value
        "crypto.createHash('sha256').update(user.passwordHash).digest('hex');",
        "function md5(password) {\n  return slow(password);\n}",
        "const stored = await bcrypt.hash(password, 12);",
        "const stored = await bcrypt.hash(password, rounds);",
        "bcrypt.hash(createHash('sha256').update(password).digest('base64'), 12);",
        "crypto.pbkdf2Sync(password, salt, 600000, 64, 'sha512');",
        "crypto.scryptSync(password, salt, 64);",
        "const digest = createHash('sha1').update(password).digest('hex');\n"
        "fetch(`https://api.pwnedpasswords.com/range/${digest.slice(0, 5)}`);",
        "// crypto.createHash('md5').update(password)",
        "function token(password, scramble) {\n  return xor(sha1(password), scramble);\n}",
    ],
)
def test_safe_password_hashes(code):
    assert ids(code + "\n") == []


def test_few_rounds_are_normal_in_tests():
    assert ids("const stored = bcrypt.hashSync(password, 1);\n", "tests/login.js") == []


# --- ZTG-JS-012 and ZTG-JS-013 session tokens (#136) ----------------------------------------

JWT = "const jwt = require('jsonwebtoken');\n"


@pytest.mark.parametrize(
    "code",
    [
        JWT + "const user = jwt.decode(req.headers.authorization);",
        JWT
        + "const token = req.headers['authorization'].split(' ')[1];\nuser = jwt.decode(token);",
        JWT + "const { token } = req.cookies;\nconst user = jwt.decode(token);",
        JWT + "jwt.verify(token, key, { algorithms: ['none'] });",
        "import jwt, { JwtPayload } from 'jsonwebtoken';\nconst user = jwt.decode(req.body.token);",
        "import { decode } from 'jsonwebtoken';\nconst user = decode(req.cookies.session);",
        "import { decodeJwt } from 'jose';\n"
        "const user = decodeJwt(cookies().get('session').value);",
    ],
)
def test_token_without_signature(code):
    assert ids(code + "\n") == ["ZTG-JS-012"]


@pytest.mark.parametrize(
    "code",
    [
        JWT + "const user = jwt.verify(req.headers.authorization, key, { algorithms: ['HS256'] });",
        JWT + "const { kid } = jwt.decode(req.cookies.token, { complete: true }).header;\n"
        "jwt.verify(req.cookies.token, keys[kid]);",
        JWT + "const left = jwt.decode(answer.access_token).exp;",  # a token of its own server
        "const name = he.decode(req.query.name);",
        JWT + "jwt.sign({ sub: user.id }, key, { expiresIn: '15m' });",
        JWT + "jwt.sign({ sub: user.id, exp: soon }, key);",
        JWT + "jwt.sign({ sub: user.id }, key, options);",
    ],
)
def test_safe_tokens(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize(
    "code",
    [
        JWT + "jwt.sign({ sub: user.id }, key);",
        JWT + "jwt.sign({ sub: user.id }, key, { algorithm: 'HS256' });",
        JWT + "jwt.verify(token, key, { ignoreExpiration: true });",
    ],
)
def test_token_that_does_not_expire(code):
    assert ids(code + "\n") == ["ZTG-JS-013"]


# --- ZTG-JS-014 open redirect (#138) --------------------------------------------------------

NEXT = "import { redirect } from 'next/navigation';\n"


@pytest.mark.parametrize(
    "code",
    [
        "res.redirect(req.query.next);",
        "res.redirect(302, req.body.url);",
        "res.redirect(req.query.next || '/');",
        "const { next } = req.query;\nres.redirect(next);",
        "res.redirect(decodeURIComponent(req.query.next));",
        "res.redirect(`https://${req.query.host}/home`);",
        "const next = request.nextUrl.searchParams.get('next');\n"
        "return NextResponse.redirect(next);",
        "return NextResponse.redirect(new URL(searchParams.get('next'), request.url));",
        NEXT
        + "export default function Page({ searchParams }) {\n  redirect(searchParams.next);\n}",
        "window.location = new URLSearchParams(location.search).get('next');",
        "const params = new URLSearchParams(location.search);\nconst next = params.get('next');\n"
        "window.location.href = next;",
        "const params = new URLSearchParams(location.search);\n"
        "location.assign(params.get('next'));",
        "const { next } = req.query;\nif (!next) return;\nres.redirect(next);",
    ],
)
def test_open_redirect(code):
    assert ids(code + "\n") == ["ZTG-JS-014"]


@pytest.mark.parametrize(
    "code",
    [
        "res.redirect('/home');",
        "res.redirect('/users/' + req.params.id);",
        "res.redirect(`/login?next=${req.query.next}`);",
        "res.redirect(`${APP_URL}/users/${req.params.id}`);",
        "res.redirect(APP_URL + req.query.path);",
        "res.redirect(`https://example.com/users/${req.params.id}`);",
        "res.redirect(PAGES[req.query.page]);",
        "res.redirect(safePath(req.query.next));",
        "const { next } = req.query;\nif (!PAGES.includes(next)) return;\nres.redirect(next);",
        "const next = req.query.next;\nres.redirect(next.startsWith('/') ? next : '/');",
        "const next = isSafe(req.query.next) ? req.query.next : '/';\nres.redirect(next);",
        "const url = new URL(req.query.next);\nif (url.host !== HOST) return;\n"
        "res.redirect(req.query.next);",
        "return NextResponse.redirect(new URL('/login', request.url));",
        "const location = req.query.city;",
        "window.location.href = '/home';",
        "window.location = `/search?q=${params.get('q')}`;",
        "const answer = redirect(req.query.next);",  # a function of the project
    ],
)
def test_safe_redirects(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize(
    "code",
    [
        "const target = new URL(req.query.url);\n"
        "if (!HOSTS.includes(target.hostname)) return;\nfetch(target);",
        "const { url } = req.body;\nif (!isAllowedUrl(url)) return;\nfetch(url);",
        "const { url } = req.body;\nvalidateUrl(url);\nfetch(url);",
    ],
)
def test_checked_address_can_be_fetched(code):
    assert ids(code + "\n") == []


@pytest.mark.parametrize("check", ["!url", "!url.startsWith( 'https://')", "url.length > 100"])
def test_condition_that_does_not_check_the_server(check):
    code = f"const {{ url }} = req.body;\nif ({check}) return;\nfetch(url);\n"
    assert ids(code) == ["ZTG-JS-009"]


# --- ZTG-JS-015 archives (#144) -------------------------------------------------------------

UNZIPPER = "const unzipper = require('unzipper');\n"


@pytest.mark.parametrize(
    "code",
    [
        "for (const e of zip.getEntries()) fs.writeFileSync(path.join(dir, e.entryName), data);",
        UNZIPPER + "entry.pipe(fs.createWriteStream(path.join(dir, entry.path)));",
        UNZIPPER + "const to = path.join(dir, entry.path);\nentry.pipe(fs.createWriteStream(to));",
        UNZIPPER + "fs.writeFile(`${dir}/${entry.path}`, data, done);",
    ],
)
def test_archive_entry_written_anywhere(code):
    assert ids(code + "\n") == ["ZTG-JS-015"]


@pytest.mark.parametrize(
    "code",
    [
        UNZIPPER
        + "const to = path.join(dir, entry.path);\nif (!to.startsWith(dir + path.sep)) return;\n"
        "fs.writeFileSync(to, data);",
        UNZIPPER + "if (entry.path.includes('..')) return;\n"
        "fs.writeFileSync(path.join(dir, entry.path), data);",
        UNZIPPER + "fs.writeFileSync(path.join(dir, path.basename(entry.path)), data);",
        UNZIPPER + "fs.writeFileSync(path.join(dir, 'data.json'), entry.path);",
        "fs.writeFileSync(path.join(dir, file.name), data);",  # no archive
    ],
)
def test_safe_archives(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-016 regular expression written by the user (#147) -------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("const pattern = new RegExp(req.query.q);", ["ZTG-JS-016"]),
        ("const { q } = req.query;\nconst pattern = new RegExp(q, 'i');", ["ZTG-JS-016"]),
        ("const pattern = RegExp(`^${req.params.name}`);", ["ZTG-JS-016"]),
        ("const pattern = new RegExp(escapeRegExp(req.query.q), 'i');", []),
        ("const q = escapeRegExp(req.query.q);\nconst pattern = new RegExp(q);", []),
        ("new RegExp(req.query.q.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&'));", []),
        ("const pattern = new RegExp('^[a-z]+$');\npattern.test(req.query.q);", []),
        ("const pattern = new RegExp(options.pattern);", []),
    ],
)
def test_regular_expression_from_input(code, expected):
    assert ids(code + "\n") == expected


# --- ZTG-JS-017 prototype pollution (#147) --------------------------------------------------

MERGE = (
    "function merge(target, source) {\n  for (const key in source) {\n    CHECK\n"
    "    if (typeof source[key] === 'object') merge(target[key], source[key]);\n"
    "    else target[key] = source[key];\n  }\n}\n"
)
ARROW = (
    "const extend = (a, b) => {\n  Object.keys(b).forEach((k) => {\n"
    "    a[k] = isObject(b[k]) ? extend(a[k], b[k]) : b[k];\n  });\n  return a;\n};\n"
)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (MERGE + "merge(settings, req.body);", ["ZTG-JS-017"]),
        (ARROW + "const { data } = req.body;\nextend(settings, data);", ["ZTG-JS-017"]),
        ("const { a, b } = req.body;\ndata[a][b] = 1;", ["ZTG-JS-017"]),
        ("data[req.params.a][req.params.b] = req.body.value;", ["ZTG-JS-017"]),
        (MERGE.replace("CHECK", "if (key === '__proto__') continue;") + "merge(s, req.body);", []),
        (MERGE + "merge(settings, defaults);", []),
        ("data[user.id][req.params.b] = 1;", []),
        ("const { a, b } = req.body;\nif (!FIELDS.includes(a)) return;\ndata[a][b] = 1;", []),
        ("const { a, b } = req.body;\nconst same = data[a][b] === 1;", []),
        ("Object.assign(settings, req.body);", ["ZTG-JS-032"]),  # not pollution (#140)
    ],
)
def test_prototype_pollution(code, expected):
    assert ids(code + "\n") == expected


# --- ZTG-JS-018 checks that pass when they fail (#148) --------------------------------------


def guard(check, handler, after="next();"):
    return (
        "function requireUser(req, res, next) {\n"
        f"  try {{\n    {check}\n  }} catch (e) {{\n    {handler}\n  }}\n  {after}\n}}\n"
    )


@pytest.mark.parametrize(
    "code",
    [
        guard("verifyToken(req.token);", ""),
        guard("await auth.checkPermission(req.user);", "console.error(e);"),
        guard("verifyToken(req.token);", "return next();", "return next();"),
        guard("const ok = authorize(req.user);", "return true;", "return false;"),
    ],
)
def test_check_that_passes_when_it_fails(code):
    assert ids(code) == ["ZTG-JS-018"]


@pytest.mark.parametrize(
    "code",
    [
        guard("verifyToken(req.token);", "return res.sendStatus(401);"),
        guard("verifyToken(req.token);", "next(e);", ""),
        guard("verifyToken(req.token);", "throw e;"),
        guard("verifyToken(req.token);", "", "return false;"),
        guard("verifyToken(req.token);", "", "throw new Error('no');"),
        guard("req.user = verifyToken(req.token);", "req.user = null; return next();"),
        guard("const ok = verifyToken(req.token);", "", "use(ok);"),
        guard("cache.clear();", ""),  # not a check
    ],
)
def test_checks_that_deny(code):
    assert ids(code) == []


# --- ZTG-JS-019 and ZTG-JS-020 small unsafe settings (#153) ---------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("new BrowserWindow({ webPreferences: { nodeIntegration: true } });", ["ZTG-JS-019"]),
        ("const webPreferences = { contextIsolation: false };", ["ZTG-JS-019"]),
        ("new BrowserWindow({ webPreferences: { webSecurity: false } });", ["ZTG-JS-019"]),
        ("new BrowserWindow({ webPreferences: { nodeIntegration: false } });", []),
        ("const options = { nodeIntegration: true };", []),  # not Electron
        ("fs.chmodSync(folder, 0o777);", ["ZTG-JS-020"]),
        ("await fs.promises.chmod(file, '666');", ["ZTG-JS-020"]),
        ("fs.chmod(file, 0o755, done);", []),
        ("fs.chmod(folder, 0o1777, done);", []),
        ("fs.chmod(file, mode, done);", []),
    ],
)
def test_small_unsafe_settings(code, expected):
    assert ids(code + "\n") == expected


# --- ZTG-JS-021 CORS open to every site, with credentials (#141) -----------------------------

ACAO = "res.setHeader('Access-Control-Allow-Origin', "
ACAC = "res.setHeader('Access-Control-Allow-Credentials', 'true');\n"


@pytest.mark.parametrize(
    "code",
    [
        "app.use(cors({ origin: true, credentials: true }));",
        "const corsOptions = {\n  origin: true,\n  credentials: true,\n};\n"
        "app.use(cors(corsOptions));",
        "app.enableCors({ origin: /.*/, credentials: true });",
        "app.use(cors({ origin: (origin, callback) => callback(null, true), credentials: true }));",
        "app.use(cors({ credentials: true, origin: function (o, cb) { cb(null, true); } }));",
        "const io = new Server(server, { cors: { origin: true, credentials: true } });",
        "import cors from '@koa/cors';\napp.use(cors({ credentials: true }));",
        ACAC + ACAO + "req.headers.origin);",
        ACAC + ACAO + "req.get('origin'));",
        "res.set({\n  'Access-Control-Allow-Origin': req.header('Origin'),\n"
        "  'Access-Control-Allow-Credentials': 'true',\n});",
        "const origin = req.headers.origin;\n" + ACAO + "origin);\n" + ACAC,
        "const { origin } = req.headers;\n" + ACAO + "origin);\n" + ACAC,
    ],
)
def test_open_cors_with_credentials(code):
    assert ids(code + "\n") == ["ZTG-JS-021"]


@pytest.mark.parametrize(
    "code",
    [
        "app.use(cors({ origin: 'https://app.example.com', credentials: true }));",
        "app.use(cors({ origin: ['https://a.example', 'https://b.example'], credentials: true }));",
        "app.use(cors({ origin: allowedOrigins, credentials: true }));",
        "app.use(cors({ origin: /\\.example\\.com$/, credentials: true }));",
        "app.use(cors({ origin: true }));",  # a public API: no cookies are sent
        "app.use(cors());",
        "app.use(cors({ origin: '*', credentials: true }));",  # browsers refuse it
        "app.use(cors({\n  origin: (origin, cb) => cb(null, ALLOWED.includes(origin)),\n"
        "  credentials: true,\n}));",
        "import cors from '@koa/cors';\napp.use(cors({ origin: 'https://app.example.com', "
        "credentials: true }));",
        "const session = { secure: true, credentials: true, origin: true };",  # not CORS
        ACAC + ACAO + "'https://app.example.com');",
        ACAO + "req.headers.origin);",  # no credentials
        "const origin = req.headers.origin;\nif (ALLOWED.includes(origin)) {\n  "
        + ACAO
        + "origin);\n  "
        + ACAC
        + "}",
        "if (req.headers.origin === 'https://app.example.com') {\n  "
        + ACAO
        + "req.headers.origin);\n  "
        + ACAC
        + "}",
    ],
)
def test_cors_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-022 to ZTG-JS-024 cookies and stored tokens (#142) ---------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("res.cookie('session', id, { httpOnly: false, secure: true });", ["ZTG-JS-022"]),
        ("res.cookie('token', jwt, { httpOnly: true, secure: false });", ["ZTG-JS-023"]),
        (
            "res.cookie('connect.sid', id, { httpOnly: false, secure: false });",
            ["ZTG-JS-022", "ZTG-JS-023"],
        ),
        ("res.cookie('auth', t, { httpOnly: true, sameSite: 'none' });", ["ZTG-JS-023"]),
        ("cookies().set('session', token, { httpOnly: false });", ["ZTG-JS-022"]),
        ("ctx.cookies.set('refresh_token', t, { secure: false });", ["ZTG-JS-023"]),
        ("setCookie(c, 'session', id, { httpOnly: false });", ["ZTG-JS-022"]),  # Hono
        (
            "app.use(session({\n  secret: process.env.SECRET,\n"
            "  cookie: { httpOnly: false, maxAge: 3600000 },\n}));",
            ["ZTG-JS-022"],
        ),
        ("localStorage.setItem('token', data.token);", ["ZTG-JS-024"]),
        ("localStorage.setItem(ACCESS_TOKEN_KEY, token);", ["ZTG-JS-024"]),
        ("localStorage.authToken = token;", ["ZTG-JS-024"]),
        ("localStorage['jwt'] = token;", ["ZTG-JS-024"]),
    ],
)
def test_cookie_flags_and_stored_tokens(code, expected):
    assert ids(code + "\n") == expected


@pytest.mark.parametrize(
    "code",
    [
        "res.cookie('session', id, { httpOnly: true, secure: true, sameSite: 'lax' });",
        "res.cookie('theme', 'dark', { httpOnly: false });",
        "res.cookie('XSRF-TOKEN', req.csrfToken(), { httpOnly: false });",
        "res.cookie('session', id, { secure: process.env.NODE_ENV === 'production' });",
        "res.cookie('session', id, { sameSite: 'none', secure: true });",
        "res.cookie(name, value, { httpOnly: false });",
        "app.use(session({ cookie: { httpOnly: true, secure: true } }));",
        "const options = { cookie: { httpOnly: false } };",  # no session in the file
        "localStorage.setItem('theme', 'dark');",
        "const token = localStorage.getItem('token');",
        "localStorage.removeItem('token');",
    ],
)
def test_cookie_flags_not_reported(code):
    assert ids(code + "\n") == []


def test_cookie_flags_not_reported_in_development_files():
    code = "res.cookie('session', id, { httpOnly: false, secure: false });\n"
    assert ids(code, "test/server.test.js") == []
    assert ids("localStorage.setItem('access_token', 'invalid');\n", "tests/login.spec.ts") == []


# --- ZTG-JS-025 tokens made with Math.random (#134) -----------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const token = Math.random().toString(36).slice(2);",
        "user.resetCode = Math.floor(100000 + Math.random() * 900000);",
        "const session = { sessionId: Math.random().toString(16) };",
        "let otp: number = Math.floor(Math.random() * 1e6);",
        "function generateToken() {\n  return Math.random().toString(36).substring(2);\n}",
        "export const makeNonce = () => Math.random().toString(36);",
    ],
)
def test_token_made_with_math_random(code):
    assert ids(code + "\n") == ["ZTG-JS-025"]


@pytest.mark.parametrize(
    "code",
    [
        "const token = crypto.randomUUID();",
        "const color = `hsl(${Math.random() * 360}, 70%, 50%)`;",
        "const delay = base * 2 ** attempt + Math.random() * 100;",
        "items.map((item) => <Row key={Math.random()} item={item} />);",
        "function rollDice() {\n  return Math.floor(Math.random() * 6) + 1;\n}",
        "const tokenCount = Math.floor(Math.random() * 10);",
        "if (Math.random() < 0.1) sample(token);",
    ],
)
def test_other_uses_of_math_random(code):
    assert ids(code + "\n") == []


def test_random_tokens_are_normal_in_tests():
    assert ids("const token = Math.random().toString(36);\n", "test/api.spec.js") == []


# --- ZTG-JS-026 to ZTG-JS-028 broken encryption, fixed IVs and keys (#135) -----------------


@pytest.mark.parametrize(
    "code",
    [
        "const cipher = crypto.createCipheriv('aes-128-ecb', key, null);",
        "const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);",
        "const cipher = crypto.createCipher('aes-256-cbc', password);",
        "const cipher = forge.cipher.createCipher('DES-CBC', key);",
        "const data = CryptoJS.TripleDES.encrypt(text, key);",
        "const data = CryptoJS.AES.encrypt(text, key, { mode: CryptoJS.mode.ECB });",
        "const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
        "const keys = forge.pki.rsa.generateKeyPair({ bits: 512 });",
        "const server = https.createServer({ key, cert, minVersion: 'TLSv1' }, app);",
        "tls.connect({ host, port, secureProtocol: 'TLSv1_method' });",
    ],
)
def test_weak_encryption(code):
    assert ids(code + "\n") == ["ZTG-JS-026"]


@pytest.mark.parametrize(
    "code",
    [
        "const cipher = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16, 0));",
        "const IV = Buffer.from('a1b2c3d4e5f6a7b8');\n"
        "const cipher = crypto.createCipheriv('aes-256-cbc', key, IV);",
        "const data = CryptoJS.AES.encrypt(t, key, { iv: CryptoJS.enc.Hex.parse('0000') });",
        "const data = await subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, key, t);",
    ],
)
def test_fixed_iv(code):
    assert ids(code + "\n") == ["ZTG-JS-027"]


@pytest.mark.parametrize(
    "code",
    [
        "const cipher = crypto.createCipheriv('aes-256-gcm', 'abcdefghijklmnopqrstuvwxyz12', iv);",
        "const data = CryptoJS.AES.encrypt(text, 'my passphrase').toString();",
        "const KEY = crypto.scryptSync('my password', 'salt', 32);\n"
        "const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);",
        "const raw = Buffer.from('0123456789abcdef');\n"
        "const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);",
    ],
)
def test_key_written_in_the_code(code):
    assert ids(code + "\n") == ["ZTG-JS-028"]


@pytest.mark.parametrize(
    "code",
    [
        "const cipher = crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12));",
        "const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });",
        "const server = https.createServer({ key, cert, minVersion: 'TLSv1.2' }, app);",
        "tls.connect({ host, port, secureProtocol: 'SSLv23_method' });",
        "const data = CryptoJS.AES.encrypt(text, process.env.SECRET).toString();",
        "const iv = crypto.randomBytes(16);\n"
        "const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);",
        "const key = crypto.scryptSync(password, salt, 32);\n"
        "const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
        "const cipher = forge.cipher.createCipher('AES-GCM', key);",
        "const hash = crypto.createHash('sha256').update(text).digest('hex');",
        "const help = \"call crypto.createCipheriv('des-cbc', key, iv)\";",
        "CryptoJS.mode.ECB = (function () { return {}; })();",  # inside the library
    ],
)
def test_encryption_not_reported(code):
    assert ids(code + "\n") == []


def test_encryption_in_tests_is_not_reported():
    code = "const cipher = crypto.createCipheriv('aes-128-ecb', 'abcdefghijklmnop', null);\n"
    assert ids(code, "test/crypto.spec.js") == []


# --- ZTG-JS-029 signatures and secrets compared with === (#209) ----------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const expected = crypto.createHmac('sha256', KEY).update(req.rawBody).digest('hex');\n"
        "if (req.headers['x-signature'] !== expected) return res.sendStatus(401);",
        "if (crypto.createHmac('sha256', key).update(body).digest('hex') === signature) ok();",
        "const hash = CryptoJS.HmacSHA256(body, key).toString();\nif (hash != given) deny();",
        "if (req.headers['x-api-key'] !== process.env.API_KEY) return res.sendStatus(401);",
        "const { token } = req.body;\nif (token != config.webhookSecret) deny();",
        "if (ctx.request.query.key === SECRET_KEY) next();",
    ],
)
def test_signature_compared_with_equals(code):
    assert ids(code + "\n") == ["ZTG-JS-029"]


@pytest.mark.parametrize(
    "code",
    [
        "const expected = crypto.createHmac('sha256', KEY).update(req.rawBody).digest();\n"
        "const given = Buffer.from(req.headers['x-signature'] || '', 'hex');\n"
        "if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) deny();",
        "const sum = crypto.createHash('sha256').update(file).digest('hex');\n"
        "if (sum !== manifest.checksum) fail();",
        "if (typeof token !== 'string') return;",
        "if (apiKey == null) throw new Error('missing key');",
        "if (req.body.token !== req.cookies.token) deny();",
        "if (user.password === req.body.password) ok();",
        "const same = a.length === b.length;",
        "if (req.query.sort === 'key') sortByKey();",
    ],
)
def test_comparisons_not_reported(code):
    assert ids(code + "\n") == []


def test_signature_compared_in_tests_is_not_reported():
    code = "expect(crypto.createHmac('sha256', k).update(b).digest('hex') === sig).toBe(true);\n"
    assert ids(code, "test/hook.spec.js") == []


# --- ZTG-JS-030 XML parsers that read external entities (#143) -----------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const doc = libxmljs.parseXml(req.body, { noent: true });",
        "const doc = libxml.parseXmlString(xml, { noblanks: true, noent: true });",
        "const options = { noent: true, dtdload: true };\nconst doc = parseXml(text, options);",
    ],
)
def test_xml_parser_reads_external_entities(code):
    assert ids(code + "\n") == ["ZTG-JS-030"]


@pytest.mark.parametrize(
    "code",
    [
        "const doc = libxmljs.parseXml(req.body);",
        "const doc = libxmljs.parseXml(req.body, { noent: false, noblanks: true });",
        "const parser = new XMLParser({ ignoreAttributes: false });\nparser.parse(xml);",
        "const config = { noent: true };",  # no XML parser in the file
    ],
)
def test_xml_parser_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-031 NoSQL injection (#139) ------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "await User.findOne({ email: req.body.email, password: req.body.password });",
        'await users.find({ $where: "this.name == \'" + req.query.n + "\'" });',
        "const { email, password } = req.body;\nawait User.findOne({ email, password });",
        "const items = await db.collection('items').find(req.query).toArray();",
        "await User.deleteMany({ 'owner': req.body['owner'] });",
        "await users.aggregate([{ $match: { $expr: { $function: { body: code, args: [] } } } }]);",
    ],
)
def test_nosql_injection(code):
    assert ids(code + "\n") == ["ZTG-JS-031"]


@pytest.mark.parametrize(
    "code",
    [
        "await User.findOne({ email: String(req.body.email) });",
        "await User.findOne({ email: { $eq: req.body.email } });",
        "await User.findOne({ where: { email: req.body.email } });",  # Sequelize
        "await users.find({ $where: 'this.age > 18' });",
        "await users.find({ $where: function () { return this.age > 18; } });",
        "const item = list.find((item) => item.id === req.body.id);",
        "await User.findOne({ _id: req.params.id });",
        "const schema = z.object({ email: z.string() });\n"
        "const { email } = schema.parse(req.body);\nawait User.findOne({ email });",
        "const text = 'use $where: ' + value;",
    ],
)
def test_nosql_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-032 whole request body saved (#140) ---------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "res.json(await User.create(req.body));",
        "await User.findByIdAndUpdate(req.params.id, req.body, { new: true });",
        "const user = new User(req.body);\nawait user.save();",
        "Object.assign(user, req.body);\nawait user.save();",
        "await prisma.user.create({ data: req.body });",
        "await prisma.user.update({ where: { id }, data: { ...req.body, at: new Date() } });",
        "const data = req.body;\nawait Post.create(data);",
        "await users.updateOne({ _id: id }, { $set: req.body });",
    ],
)
def test_whole_body_saved(code):
    assert ids(code + "\n") == ["ZTG-JS-032"]


@pytest.mark.parametrize(
    "code",
    [
        "const { email, name } = req.body;\nres.json(await User.create({ email, name }));",
        "const hmac = crypto.createHmac('sha256', key);\nhmac.update(req.body);",
        "crypto.createHash('sha256').update(req.body).digest('hex');",
        "const params = new URLSearchParams(req.body);",
        "const copy = Object.assign({}, req.body);",
        "await User.create({ email: req.body.email });",
        "const data = schema.parse(req.body);\nawait User.create(data);",
        "const body = z.object({ name: z.string() }).parse(req.body);\n"
        "await User.create(req.body);",
        "cache.set(key, req.body);",
        "Tutorial.updateById(id, new Tutorial(req.body), done);",
    ],
)
def test_whole_body_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-033 OAuth login without state (#152) -------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "res.redirect(`https://x/o/oauth2/auth?response_type=code&client_id=${CLIENT_ID}`);",
        "res.redirect(`https://x/auth?response_type=code&client_id=${ID}&state=12345`);",
        "const params = new URLSearchParams({ response_type: 'code', client_id: ID });",
        "app.get('/cb', async (req, res) => {\n  const { code } = req.query;\n"
        "  await exchange({ grant_type: 'authorization_code', code });\n});",
    ],
)
def test_oauth_without_state(code):
    assert ids(code + "\n") == ["ZTG-JS-033"]


@pytest.mark.parametrize(
    "code",
    [
        "const state = crypto.randomUUID();\nreq.session.state = state;\n"
        "res.redirect(`https://x/auth?response_type=code&client_id=${ID}&state=${state}`);",
        "const params = new URLSearchParams({ response_type: 'code', client_id: ID, state });",
        "app.get('/cb', async (req, res) => {\n"
        "  if (req.query.state !== req.session.state) return res.sendStatus(403);\n"
        "  await exchange({ grant_type: 'authorization_code', code: req.query.code });\n});",
        "app.get('/auth/google', passport.authenticate('google', { state: true }));",
        "const coupon = await Coupon.findOne({ code: String(req.query.code) });",
    ],
)
def test_oauth_with_state(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-034 and ZTG-JS-035 WebSockets without login (#150) -----------------------------

SOCKETS = "import { verifyToken } from './auth.js';\napp.use('/api', verifyToken);\n"
IO = "const { Server } = require('socket.io');\napp.use(requireAuth);\n"


@pytest.mark.parametrize(
    "code, expected",
    [
        (
            SOCKETS + "const sockets = new WebSocketServer({ server });\n"
            "sockets.on('connection', (socket) => {\n"
            "  socket.on('message', (data) => saveScore(JSON.parse(data)));\n});",
            ["ZTG-JS-034"],
        ),
        (
            IO + "const io = new Server(server, { cors: { origin: '*', credentials: true } });\n"
            "io.on('connection', (socket) => { socket.on('chat', send); });",
            ["ZTG-JS-035", "ZTG-JS-034"],
        ),
        (
            IO + "const io = new Server(server, { cors: { credentials: true, origin: '*' } });\n"
            "io.use((socket, next) => check(socket.handshake.auth.token, next));",
            ["ZTG-JS-035"],
        ),
    ],
)
def test_websocket_without_login(code, expected):
    assert ids(code + "\n") == expected


@pytest.mark.parametrize(
    "code",
    [
        SOCKETS + "const sockets = new WebSocketServer({ server });\n"
        "sockets.on('connection', (socket, request) => {\n"
        "  const user = userOf(request.headers.cookie);\n  if (!user) return socket.close();\n});",
        IO + "const io = new Server(server);\n"
        "io.use((socket, next) => check(socket.handshake.auth.token, next));\n"
        "io.on('connection', (socket) => { socket.on('chat', send); });",
        SOCKETS + "const wss = new WebSocketServer({ noServer: true });\n"
        "server.on('upgrade', (req, socket, head) => wss.handleUpgrade(req, socket, head, done));\n"
        "wss.on('connection', (ws) => ws.on('message', echo));",
        "const wss = new WebSocketServer({ port: 8080 });\n"  # no login anywhere: a public socket
        "wss.on('connection', (ws) => ws.on('message', echo));",
        IO + "const io = new Server(server, { cors: { origin: ['https://app.example.com'] } });\n"
        "io.use(authenticateSocket);",
    ],
)
def test_websocket_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-036 to ZTG-JS-038 messages between windows (#211) ------------------------------

LISTENER = (
    'window.addEventListener("message", (event) => {\n  CHECK  runCommand(event.data.command);\n});'
)


@pytest.mark.parametrize(
    "code, expected",
    [
        (LISTENER.replace("CHECK", ""), ["ZTG-JS-036"]),
        ("function onMessage(event) {\n  apply(event.data);\n}\n"
         "window.addEventListener('message', onMessage);", ["ZTG-JS-036"]),
        ("window.onmessage = (e) => {\n  show(e.data);\n};", ["ZTG-JS-036"]),
        ('window.opener.postMessage({ token }, "*");', ["ZTG-JS-037"]),
        ("parent.postMessage({ type: 'session', accessToken }, '*');", ["ZTG-JS-037"]),
        ("parent.postMessage({ height: document.body.scrollHeight }, '*');", ["ZTG-JS-038"]),
    ],
)  # fmt: skip
def test_messages_between_windows(code, expected):
    assert ids(code + "\n") == expected


@pytest.mark.parametrize(
    "code",
    [
        LISTENER.replace("CHECK", 'if (event.origin !== "https://app.example.com") return;\n'),
        LISTENER.replace("CHECK", "if (event.source !== frame.contentWindow) return;\n"),
        "const onMessage = ({ origin, data }) => {\n  if (origin !== SITE) return;\n"
        "  apply(data);\n};\n"
        "window.addEventListener('message', onMessage);",
        "window.addEventListener('message', () => refresh());",
        'window.opener.postMessage({ token }, "https://app.example.com");',
        "worker.postMessage({ token });\nport.postMessage(data);",
        "_global.postMessage(token, '*');",  # a timer that posts to its own window
        "self.addEventListener('message', (event) => run(event.data));",
        "socket.addEventListener('message', (event) => show(event.data));",
        "channel.onmessage = (event) => show(event.data);",
    ],
)
def test_messages_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-039 to ZTG-JS-041 uploads (#210) ------------------------------------------------

STORAGE = "const storage = multer.diskStorage({\n  destination: FOLDER,\n  filename: NAME,\n});\n"
LIMITS = "const upload = multer({ storage, fileFilter: images, limits: { fileSize: 1e6 } });"


@pytest.mark.parametrize(
    "code, expected",
    [
        (STORAGE.replace("FOLDER", "'public/uploads'")
         .replace("NAME", "(req, file, cb) => cb(null, file.originalname)") + LIMITS,
         ["ZTG-JS-039"]),
        (STORAGE.replace("FOLDER", "'data/uploads'")
         .replace("NAME", "(req, file, cb) => cb(null, Date.now() + '-' + "
                  "file.originalname)") + LIMITS,
         ["ZTG-JS-040"]),
        ("const file = req.files.avatar;\nfile.mv(path.join(__dirname, 'public', file.name));",
         ["ZTG-JS-039"]),
        ("const upload = multer({ dest: 'uploads/' });", ["ZTG-JS-041"]),
        ("app.post('/up', multer().single('file'), save);", ["ZTG-JS-041"]),
    ],
)  # fmt: skip
def test_uploads(code, expected):
    assert ids(code + "\n") == expected


@pytest.mark.parametrize(
    "code",
    [
        STORAGE.replace("FOLDER", "'public/uploads'").replace(
            "NAME", "(req, file, cb) => cb(null, crypto.randomUUID())"
        )
        + LIMITS,
        "const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5e6 } });",
        "await fs.writeFile(path.join(dir, user.name + '.json'), data);",
        "const upload = multer({ fileFilter: images });",
    ],
)
def test_uploads_not_reported(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-042 and ZTG-JS-043 protection defined but never used (#151) --------------------


@pytest.mark.parametrize(
    "code, expected",
    [
        ("const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });\napp.post('/login', login);",
         ["ZTG-JS-042"]),
        ("const headers = helmet();\napp.listen(3000);", ["ZTG-JS-043"]),
        ("const csrfProtection = csrf({ cookie: true });\napp.post('/pay', pay);", ["ZTG-JS-043"]),
        ("function requireAuth(req, res, next) {\n  if (!req.user) return res.sendStatus(401);\n"
         "  next();\n}\napp.get('/admin', admin);", ["ZTG-JS-043"]),
    ],
)  # fmt: skip
def test_protection_never_used(code, expected):
    assert ids(code + "\n") == expected


@pytest.mark.parametrize(
    "code",
    [
        "const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });\n"
        "app.post('/login', loginLimiter, login);",
        "export const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });",
        "const limiter = rateLimit({ max: 5 });\nmodule.exports = { limiter };",
        "app.use(helmet());",
        "const requireAuth = (req, res, next) => next();\napp.get('/admin', requireAuth, admin);",
        "function logRequest(req, res, next) {\n  next();\n}",
    ],
)
def test_protection_used(code):
    assert ids(code + "\n") == []


# --- ZTG-JS-044 route that changes data without a login check (#149) -----------------------

ROUTER = "const router = express.Router();\nrouter.put('/profile', requireAuth, updateProfile);\n"
NEXT_GET = (
    "export async function GET(req) {\n  const session = await auth();\n"
    "  if (!session) return new Response(null, { status: 401 });\n  return Response.json([]);\n}\n"
)


@pytest.mark.parametrize(
    "code, name",
    [
        (ROUTER + "router.delete('/posts/:id', deletePost);", "routes.js"),
        (ROUTER + "router.post('/posts', async (req, res) => {\n"
         "  await Post.create({ title: req.body.title });\n});",
         "routes.js"),
        (ROUTER + "router.get('/admin/users', listUsers);", "routes.js"),
        (NEXT_GET + "export async function DELETE(req) {\n  await removeAll();\n}",
         "app/api/posts/route.ts"),
    ],
)  # fmt: skip
def test_route_without_login(code, name):
    assert ids(code + "\n", name) == ["ZTG-JS-044"]


@pytest.mark.parametrize(
    "code, name",
    [
        (ROUTER + "router.delete('/posts/:id', requireAuth, deletePost);", "routes.js"),
        ("const router = express.Router();\nrouter.delete('/posts/:id', deletePost);", "routes.js"),
        ("const router = express.Router();\nrouter.use(requireAuth);\n"
         "router.delete('/posts/:id', deletePost);\n"
         "router.put('/me', isAdmin, save);", "routes.js"),
        (ROUTER + "router.post('/login', login);\nrouter.post('/webhooks/stripe', onStripe);",
         "routes.js"),
        (ROUTER + "router.post('/users', async (req, res) => {\n"
         "  await User.create({ name: req.body.name });\n});",
         "routes.js"),
        (ROUTER + "router.delete('/posts/:id', async (req, res) => {\n"
         "  if (!req.user) return res.sendStatus(401);\n});", "routes.js"),
        (ROUTER + "axios.post('/api/posts', data);", "routes.js"),
        (ROUTER + "router.get('/posts', listPosts);", "routes.js"),
        (NEXT_GET + "export const DELETE = withAuth(async (req) => {\n  await removeAll();\n});",
         "app/api/posts/route.ts"),
        (NEXT_GET + "export async function POST(req) {\n  await handle(req);\n}",
         "app/api/webhooks/stripe/route.ts"),
        (ROUTER + "router.delete('/posts/:id', deletePost);", "test/routes.test.js"),
    ],
)  # fmt: skip
def test_route_with_login_or_public(code, name):
    assert ids(code + "\n", name) == []


# --- answers of AI models used as input (#146) ----------------------------------------------

COMPLETION = (
    "const completion = await openai.chat.completions.create({\n  model,\n  messages,\n});\n"
)


@pytest.mark.parametrize(
    "code, expected",
    [
        (COMPLETION + "const sql = completion.choices[0].message.content;\nawait db.query(sql);",
         "ZTG-JS-004"),
        ("const answer = completion.choices[0].message.content;\n"
         "await db.query(`SELECT * FROM t WHERE name = '${answer}'`);", "ZTG-JS-004"),
        ("const { exec } = require('child_process');\n"
         "const { text } = await generateText({ model, prompt });\nexec(text);", "ZTG-JS-003"),
        ("const msg = await anthropic.messages.create({ model, max_tokens: 9, messages });\n"
         "el.innerHTML = msg.content[0].text;", "ZTG-JS-002"),
        ("const res = await llm.invoke(question);\neval(res.content);", "ZTG-JS-001"),
    ],
)  # fmt: skip
def test_model_answer_is_input(code, expected):
    findings = JavaScriptRulesDetector().scan(SourceFile(Path("app.js"), code + "\n"))
    assert [f.rule_id for f in findings] == [expected]
    assert findings[0].message.endswith("the value is text written by an AI model")
    assert findings[0].fix_hint.startswith("treat the answer of the model as user input")


@pytest.mark.parametrize(
    "code",
    [
        "const { text } = await generateText({ model, prompt });\n"
        "await db.query('SELECT * FROM t WHERE name = $1', [text]);",
        "const { text } = await generateText({ model, prompt });\nel.textContent = text;",
        "const { exec } = require('child_process');\n"
        "const data = await ipcRenderer.invoke('read');\nexec(data);",
        "const query = buildQuery(req.body);\nawait db.query(query);",
    ],
)
def test_model_answer_used_safely(code):
    assert ids(code + "\n") == []


def test_whole_query_from_the_request():
    findings = JavaScriptRulesDetector().scan(
        SourceFile(Path("app.js"), "db.query(req.body.sql);\n")
    )
    assert [(f.rule_id, f.message) for f in findings] == [("ZTG-JS-004", "SQL injection")]


# --- input followed into functions of the same file (#132) ---------------------------------

LOAD = (
    "async function load(address) {\n  const answer = await fetch(address);\n"
    "  return answer.json();\n}\n"
)


@pytest.mark.parametrize(
    "code",
    [
        LOAD + "app.get('/p', async (req, res) => {\n  res.json(await load(req.query.url));\n});",
        LOAD.replace("async function load(address) {", "const load = async (address) => {")
        + "app.get('/p', async (req, res) => {\n  res.json(await load(req.query.url));\n});",
        LOAD + "app.get('/p', async (req, res) => {\n  const { url } = req.query;\n"
        "  res.json(await load(url));\n});",
    ],
)
def test_input_followed_into_a_helper(code):
    findings = JavaScriptRulesDetector().scan(SourceFile(Path("app.js"), code + "\n"))
    assert [(f.rule_id, f.line) for f in findings] == [("ZTG-JS-009", 2)]
    assert findings[0].message.startswith(
        "Server-side request forgery: the value is input passed to load() on line "
    )


@pytest.mark.parametrize(
    "code",
    [
        LOAD + "app.get('/s', async (req, res) => res.json(await load('https://x.example.com/')));",
        "function get(id, address) {\n  return fetch(address);\n}\n"
        "app.get('/x', (req, res) => get(req.query.id, 'https://x.example.com/'));",
        LOAD + "function load(x) {\n  return 1;\n}\n"
        "app.get('/p', async (req, res) => res.json(await load(req.query.url)));",
        "function show(id) {\n  return db.query('SELECT * FROM t WHERE id = $1', [id]);\n}\n"
        "app.get('/s', (req, res) => show(req.params.id));",
    ],
)
def test_helper_without_input_not_reported(code):
    assert ids(code + "\n") == []


# --- input in Next.js, Hono and Koa (#131) --------------------------------------------------


@pytest.mark.parametrize(
    "code, name, expected",
    [
        ("export async function GET(request) {\n"
         "  const url = request.nextUrl.searchParams.get('url');\n  return fetch(url!);\n}",
         "app/api/preview/route.ts", "ZTG-JS-009"),
        ("export async function GET(request) {\n"
         "  const url = new URL(request.url).searchParams.get('url');\n  return fetch(url);\n}",
         "app/api/preview/route.ts", "ZTG-JS-009"),
        ("export async function POST(request) {\n  const { name } = await request.json();\n"
         "  return fs.readFile(path.join(process.cwd(), 'files', name));\n}",
         "app/api/files/route.ts", "ZTG-JS-008"),
        ("export async function POST(request) {\n  const form = await request.formData();\n"
         "  return fetch(form.get('url'));\n}", "app/api/u/route.ts", "ZTG-JS-009"),
        ("export default async function Page({ searchParams }) {\n"
         "  const r = await fetch(searchParams.url);\n  return r.text();\n}",
         "app/preview/page.tsx", "ZTG-JS-009"),
        ("'use server';\nexport async function readNote(name) {\n"
         "  return fs.readFile(path.join('notes', name));\n}", "app/actions.ts", "ZTG-JS-008"),
        ("export default function Form() {\n  async function save(formData) {\n"
         "    'use server';\n    await fetch(formData.get('url'));\n  }\n}", "app/form.tsx",
         "ZTG-JS-009"),
        ("app.get('/p', async (c) => {\n  const url = c.req.query('url');\n"
         "  return c.json(await fetch(url));\n});", "app.ts", "ZTG-JS-009"),
        ("app.get('/f/:name', async (c) => {\n"
         "  return c.body(await fs.readFile(path.join('files', c.req.param('name'))));\n});",
         "app.ts", "ZTG-JS-008"),
        ("router.get('/p', async (ctx) => {\n  ctx.body = await fetch(ctx.query.url);\n});",
         "app.js", "ZTG-JS-009"),
        ("router.post('/p', async (ctx) => {\n  await fetch(ctx.request.body.url);\n});",
         "app.js", "ZTG-JS-009"),
    ],
)  # fmt: skip
def test_input_of_next_hono_and_koa(code, name, expected):
    assert ids(code + "\n", name) == [expected]


@pytest.mark.parametrize(
    "code, name",
    [
        ("export async function GET(request) {\n"
         "  const id = Number(request.nextUrl.searchParams.get('id'));\n"
         "  return fetch(`https://api.example.com/pages/${id}`);\n}", "app/api/preview/route.ts"),
        ("export async function POST(request) {\n  const { name } = await request.json();\n"
         "  return fs.readFile(path.join(process.cwd(), 'files', path.basename(name)));\n}",
         "app/api/files/route.ts"),
        ("export async function readNote(name) {\n"
         "  return fs.readFile(path.join('notes', name));\n}", "app/util.ts"),
        ("export async function load(params) {\n  return fetch(params.url);\n}", "lib/api.ts"),
        ("app.get('/f/:file', (c) =>\n"
         "  fetch(`http://${server.address}:${server.port}/${c.req.param('file')}`));", "app.ts"),
    ],
)  # fmt: skip
def test_safe_input_of_next_hono_and_koa(code, name):
    assert ids(code + "\n", name) == []


def test_input_chooses_the_server_of_a_template():
    assert ids("app.get('/f', (req, res) => fetch(`http://${req.query.host}/x`));\n") == [
        "ZTG-JS-009"
    ]


# --- ZTG-JS-045 AI key sent to the browser (#168) ------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "new OpenAI({ apiKey: import.meta.env.VITE_AI_KEY, dangerouslyAllowBrowser: true });",
        "new OpenAI({ apiKey: process.env.OPENAI_API_KEY, dangerouslyAllowBrowser: true });",
        "new Anthropic({ dangerouslyAllowBrowser: true });",
        "new OpenAI({\n  apiKey: 'sk-proj-abc',\n  dangerouslyAllowBrowser: true,\n});",
    ],
)
def test_ai_key_sent_to_the_browser(code):
    assert "ZTG-JS-045" in ids(code + "\n", "chat.ts")


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ("new OpenAI({ apiKey: userKey, dangerouslyAllowBrowser: true });", "chat.ts"),
        ("new OpenAI({ apiKey, dangerouslyAllowBrowser: true });", "chat.ts"),
        ("new Anthropic({ apiKey: settings.key, dangerouslyAllowBrowser: true });", "chat.ts"),
        ("new OpenAI({ apiKey: process.env.OPENAI_API_KEY });", "chat.ts"),
        ("new OpenAI({ dangerouslyAllowBrowser: false });", "chat.ts"),
        ("new OpenAI({ dangerouslyAllowBrowser: true });", "tests/chat.test.ts"),
    ],
)
def test_ai_key_of_the_user_or_on_the_server(code, name):
    assert "ZTG-JS-045" not in ids(code + "\n", name)


def test_hook_end_to_end(tmp_path):
    path = tmp_path / "api.ts"
    path.write_text("db.query(`SELECT * FROM t WHERE id = ${req.params.id}`);\n", encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == 2
    assert (
        stderr.getvalue()
        .decode()
        .splitlines()[1]
        .startswith("api.ts:1  ZTG-JS-004 SQL injection (CWE-89)  use placeholders")
    )


# --- functions of "fs" imported by their name ------------------------------------------------


@pytest.mark.parametrize(
    "start",
    [
        'import { readFile } from "node:fs/promises";',
        'import { existsSync, readFile } from "fs";',
        "const { readFile } = require('fs/promises');",
        'import { readFile as load } from "fs/promises";',
        'import files from "node:fs/promises";',
    ],
)
def test_js_file_functions_imported_by_name(start):
    call = "load" if " as load" in start else "files.readFile" if "files" in start else "readFile"
    code = f"{start}\napp.get('/f', (req, res) => {call}(req.query.name));"
    assert ids(code) == ["ZTG-JS-008"]
    assert ids(code.replace("req.query.name", "NOTES[req.query.name]")) == []


def test_js_another_function_with_that_name_is_not_a_file_function():
    code = 'import { readFile } from "./notes";\napp.get("/", (req) => readFile(req.query.name));'
    assert ids(code) == []


def test_a_call_written_inside_a_string_is_not_a_call():
    call = "require('fs').writeFileSync(req.query.name)"
    assert ids(f"app.get('/', (req) => {call});") == ["ZTG-JS-008"]
    assert ids(f"app.get('/', (req) => show(`{call}`));") == []


@pytest.mark.parametrize(
    ("code", "found"),
    [
        ('const table = "t1";\ndb.query(`SELECT * FROM ${table}`);\n', []),
        ("db.query(`SELECT * FROM ${USERS_TABLE} WHERE id = ?`, [id]);\n", []),
        ("db.query(`SELECT * FROM ${tables.USERS}`);\n", []),
        ("db.query(`SELECT * FROM t WHERE id = $${n}`);\n", []),
        (
            'const table = "t1";\nconst f = (table) => db.query(`SELECT * FROM ${table}`);\n',
            ["ZTG-JS-004"],
        ),
        ('let table = "t1";\ndb.query(`SELECT * FROM ${table}`);\n', ["ZTG-JS-004"]),
        ("const q = `a${x}`;\ndb.query(`SELECT * FROM t WHERE n = ${q}`);\n", ["ZTG-JS-004"]),
        (
            'const t = "t1";\ndb.query(`SELECT * FROM ${t} WHERE n = ${req.query.n}`);\n',
            ["ZTG-JS-004"],
        ),
    ],
)
def test_constants_in_sql_templates(code, found):
    """#279: a constant of the module is not a value, but a name that can change still is."""
    assert ids(code, "a.ts") == found
