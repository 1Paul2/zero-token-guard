"""The rules for Java and Kotlin (#165)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaRulesDetector, SourceFile

SQL, XSS, COMMAND, PATH, SSRF, DESERIALIZATION, XXE = (f"ZTG-JAVA-{n:03}" for n in range(1, 8))
TLS, REDIRECT, CSRF, OPEN_ROUTES, PASSWORD, TOKEN, EXPRESSION = (
    f"ZTG-JAVA-{n:03}" for n in range(8, 15)
)


def ids(code, name="App.java"):
    return [f.rule_id for f in JavaRulesDetector().scan(SourceFile(Path(name), code))]


def route(body, parameter="@RequestParam String value"):
    return ids(
        "@RestController\nclass Api {\n"
        f'    @GetMapping("/a")\n    Object handle({parameter}) throws Exception {{\n'
        f"        {body}\n    }}\n}}\n"
    )


def servlet(body):
    return ids(
        "class Api extends HttpServlet {\n"
        "    protected void doGet(HttpServletRequest request, HttpServletResponse response)"
        " throws IOException {\n"
        f"        {body}\n    }}\n}}\n"
    )


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ('return jdbc.queryForList("SELECT * FROM t WHERE a = \'" + value + "\'");', SQL),
        (
            "String sql = String.format(\"SELECT * FROM t WHERE a = '%s'\", value);\n"
            "return em.createNativeQuery(sql).getResultList();",
            SQL,
        ),
        ('Runtime.getRuntime().exec("ping -c 1 " + value); return 1;', COMMAND),
        ('new ProcessBuilder("bash", "-c", "ls " + value).start(); return 1;', COMMAND),
        ('return Files.readString(Path.of("/srv/" + value));', PATH),
        ("return new URL(value).openStream();", SSRF),
        ('return "redirect:" + value;', REDIRECT),
        ("return ResponseEntity.status(302).location(URI.create(value)).build();", REDIRECT),
        ("return new SpelExpressionParser().parseExpression(value).getValue();", EXPRESSION),
    ],
)
def test_dangerous_in_a_route(body, rule):
    assert rule in route(body)


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        (
            'String id = request.getParameter("id");\n'
            'connection.createStatement().executeQuery("SELECT * FROM t WHERE id = " + id);',
            SQL,
        ),
        ('response.getWriter().print("<p>" + request.getParameter("q") + "</p>");', XSS),
        ('response.sendRedirect(request.getParameter("next"));', REDIRECT),
    ],
)
def test_dangerous_in_a_servlet(body, rule):
    assert rule in servlet(body)


@pytest.mark.parametrize(
    "body",
    [
        'return jdbc.queryForList("SELECT * FROM t WHERE a = ?", value);',
        'new ProcessBuilder("ping", "-c", "1", value).start(); return 1;',
        'return restTemplate.getForObject("https://api.example.com/" + value, String.class);',
        'return "redirect:/items/" + value.length();',
        'log.info("SELECT * FROM t WHERE a = " + value); return 1;',
        'throw new IllegalArgumentException("delete from t where a = " + value);',
    ],
)
def test_safe_in_a_route(body):
    assert route(body) == []


def test_numbers_of_the_request_are_not_text():
    body = 'return Files.readAllBytes(Paths.get("/srv/" + id + ".txt"));'
    assert route(body, "@RequestParam long id") == []
    assert PATH in route(body.replace("id +", "name +"), "@RequestParam String name")


def test_text_parameters_of_a_public_function_in_queries():
    code = (
        "class Repo {\n    List<Row> find(String name) {\n"
        '        return jdbc.queryForList("SELECT * FROM t WHERE a = \'" + name + "\'");\n'
        "    }\n}\n"
    )
    assert ids(code) == [SQL]
    assert ids(code.replace("List<Row> find", "private List<Row> find")) == []


def test_kotlin():
    code = (
        "@RestController\nclass Api(val jdbc: JdbcTemplate) {\n"
        '    @GetMapping("/a")\n    fun find(@RequestParam name: String): Any {\n'
        '        Runtime.getRuntime().exec("ping ${name}")\n'
        "        return jdbc.queryForList(\"SELECT * FROM t WHERE a = '$name'\")\n    }\n}\n"
    )
    assert ids(code, "Api.kt") == [COMMAND, SQL]


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ("Object o = new ObjectInputStream(input).readObject();", DESERIALIZATION),
        ("mapper.enableDefaultTyping();", DESERIALIZATION),
        ("XMLDecoder decoder = new XMLDecoder(input);", DESERIALIZATION),
        ("var f = DocumentBuilderFactory.newInstance();", XXE),
        ("var f = XMLInputFactory.newFactory();", XXE),
        ("public void checkServerTrusted(X509Certificate[] c, String a) {}", TLS),
        ("connection.setHostnameVerifier((host, session) -> true);", TLS),
        ("builder.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);", TLS),
        ("http.csrf().disable().formLogin();", CSRF),
        ("http.authorizeHttpRequests(a -> a.anyRequest().permitAll());", OPEN_ROUTES),
        (
            'var d = MessageDigest.getInstance("MD5");\nd.update(password.getBytes());',
            PASSWORD,
        ),
        ("String sessionToken = Integer.toString(new Random().nextInt());", TOKEN),
    ],
)
def test_settings(code, rule):
    assert rule in ids(f"class A {{\n    void a() {{\n        {code}\n    }}\n}}\n")


@pytest.mark.parametrize(
    "code",
    [
        "var f = DocumentBuilderFactory.newInstance();\n"
        'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
        "var s = new ObjectInputStream(input);\ns.setObjectInputFilter(filter);",
        "SecurityJackson2Modules.enableDefaultTyping(mapper);",
        "BiPredicate<A, A> any = (left, right) -> true;",
        "http.csrf().disable().sessionManagement()"
        ".sessionCreationPolicy(SessionCreationPolicy.STATELESS).formLogin();",
        "http.csrf().disable();",
        "int jitter = new Random().nextInt(100);",
        'var d = MessageDigest.getInstance("SHA-256");\nd.update(content.getBytes());',
    ],
)
def test_safe_settings(code):
    assert ids(f"class A {{\n    void a() {{\n        {code}\n    }}\n}}\n") == []


def test_settings_in_tests():
    code = "class A {\n    void a() {\n        new ObjectInputStream(input);\n    }\n}\n"
    assert ids(code, "src/test/java/AppTest.java") == []
    assert ids("import org.apache.http.conn.ssl.NoopHostnameVerifier;\n") == []
