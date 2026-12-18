"""The rules for Go (#164)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import GoRulesDetector, SourceFile

SQL, XSS, COMMAND, PATH, SSRF = (f"ZTG-GO-{n:03}" for n in range(1, 6))
TLS, REDIRECT, TEMPLATE, TOKEN, PASSWORD = (f"ZTG-GO-{n:03}" for n in range(6, 11))


def ids(code, name="main.go"):
    return [f.rule_id for f in GoRulesDetector().scan(SourceFile(Path(name), code))]


def handler(body):
    start = "package main\n\nfunc handle(w http.ResponseWriter, r *http.Request) {\n"
    return ids(start + body + "\n}\n")


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ('db.Query("SELECT * FROM users WHERE id = " + r.URL.Query().Get("id"))', SQL),
        ('id := r.FormValue("id")\nq := fmt.Sprintf("SELECT a FROM t WHERE id = \'%s\'", id)', SQL),
        ("db.QueryContext(ctx, `SELECT a FROM t WHERE n = '` + r.FormValue(\"n\") + `'`)", SQL),
        ('db.Order(r.URL.Query().Get("sort")).Find(&users)', SQL),
        ('id := mux.Vars(r)["id"]\ndb.Exec("DELETE FROM t WHERE id = " + id)', SQL),
        (
            "var order Order\njson.NewDecoder(r.Body).Decode(&order)\n"
            'db.Exec("UPDATE t SET note = \'" + order.Note + "\'")',
            SQL,
        ),
        (
            "body, _ := io.ReadAll(r.Body)\nvar order Order\njson.Unmarshal(body, &order)\n"
            'db.Exec("UPDATE t SET note = \'" + order.Note + "\'")',
            SQL,
        ),
        ('fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("name"))', XSS),
        ('w.Write([]byte("<p>" + r.FormValue("name") + "</p>"))', XSS),
        ('data["bio"] = template.HTML(r.FormValue("bio"))', XSS),
        ('exec.Command("bash", "-c", "ls "+r.FormValue("dir")).Run()', COMMAND),
        ('exec.Command(r.FormValue("program")).Run()', COMMAND),
        ('f, _ := os.Open("files/" + chi.URLParam(r, "name"))', PATH),
        ('http.ServeFile(w, r, "static/"+r.URL.Path)', PATH),
        ('target := r.URL.Query().Get("url")\nhttp.Get(target)', SSRF),
        ('req, _ := http.NewRequest("GET", "http://"+r.FormValue("host")+"/x", nil)', SSRF),
        ('http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)', REDIRECT),
    ],
)
def test_dangerous(body, rule):
    assert handler(body) == [rule]


@pytest.mark.parametrize(
    "body",
    [
        'db.Query("SELECT * FROM users WHERE id = $1", r.URL.Query().Get("id"))',
        'id := r.FormValue("id")\nq := fmt.Sprintf("SELECT a FROM t WHERE id = %d", id)',
        'n, _ := strconv.Atoi(r.FormValue("id"))\n'
        'db.Exec("DELETE FROM t WHERE id = " + fmt.Sprint(n))',
        'db.Where("name = ?", r.FormValue("name")).Find(&users)',
        'log.Printf("SELECT failed for id = %s", r.FormValue("id"))',
        'fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.URL.Query().Get("name")))',
        'fmt.Fprintf(w, "Hello %s", r.URL.Query().Get("name"))',
        'exec.Command("ls", "-l", r.FormValue("dir")).Run()',
        'exec.Command("sh", "-c", "ls -l").Run()',
        'f, _ := os.Open("files/" + filepath.Base(chi.URLParam(r, "name")))',
        'http.Get("https://api.example.com/users/" + r.FormValue("id"))',
        'target := baseURL + "/users/" + r.FormValue("id")\nhttp.Get(target)',
        'http.Redirect(w, r, "/search?q="+url.QueryEscape(r.FormValue("q")), http.StatusFound)',
        'http.Redirect(w, r, "/search?q="+r.FormValue("q"), http.StatusFound)',
        "data, _ := os.ReadFile(path)\nvar cfg Config\n"
        "json.Unmarshal(data, &cfg)\nhttp.Get(cfg.URL)",
    ],
)
def test_safe(body):
    assert handler(body) == []


def test_parameters_of_text_in_queries_and_commands():
    code = (
        "package store\n\nfunc find(name string, limit int) {\n"
        '\tdb.Query("SELECT * FROM t WHERE n = \'" + name + "\' LIMIT " + strconv.Itoa(limit))\n'
        '\texec.Command("sh", "-c", "grep "+name+" log.txt").Run()\n}\n'
    )
    assert ids(code) == [SQL, COMMAND]
    assert ids(code.replace("name string", "name int")) == []


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ("package x\n\nvar c = &tls.Config{InsecureSkipVerify: true}\n", TLS),
        (
            'package x\n\nimport "text/template"\n\nfunc page(w http.ResponseWriter) {\n'
            "\tt.Execute(w, data)\n}\n",
            TEMPLATE,
        ),
        (
            'package x\n\nimport "math/rand"\n\nfunc makeToken() string {\n'
            "\treturn fmt.Sprint(rand.Int63())\n}\n",
            TOKEN,
        ),
        ("package x\n\nfunc store(p string) {\n\tmd5.Sum([]byte(user.Password))\n}\n", PASSWORD),
    ],
)
def test_settings(code, rule):
    assert ids(code) == [rule]


@pytest.mark.parametrize(
    "code",
    [
        "package x\n\nvar c = &tls.Config{InsecureSkipVerify: false}\n",
        'package x\n\nimport (\n\t"html/template"\n\ttt "text/template"\n)'
        "\n\nfunc page(w io.Writer) {\n"
        "\tt.Execute(w, data)\n}\n",
        'package x\n\nimport "math/rand"\n\nfunc shuffle() int {\n\treturn rand.Intn(10)\n}\n',
        "package x\n\nfunc etag(body []byte) {\n\tmd5.Sum([]byte(body))\n}\n",
    ],
)
def test_safe_settings(code):
    assert ids(code) == []


def test_settings_in_tests():
    assert ids("package x\n\nvar c = &tls.Config{InsecureSkipVerify: true}\n", "x_test.go") == []
