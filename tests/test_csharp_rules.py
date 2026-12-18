"""The rules for C# (#165)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import CSharpRulesDetector, SourceFile

SQL, XSS, COMMAND, PATH, SSRF, DESERIALIZATION = (f"ZTG-CS-{n:03}" for n in range(1, 7))
XXE, TLS, REDIRECT, PASSWORD, TOKEN = (f"ZTG-CS-{n:03}" for n in range(7, 12))


def ids(code, name="Program.cs"):
    return [f.rule_id for f in CSharpRulesDetector().scan(SourceFile(Path(name), code))]


def action(body, parameter="string value"):
    return ids(
        "public class ApiController : Controller\n{\n    [HttpGet]\n"
        f"    public IActionResult Handle({parameter})\n    {{\n        {body}\n    }}\n}}\n"
    )


@pytest.mark.parametrize(
    ("body", "rule"),
    [
        ('var c = new SqlCommand("SELECT * FROM T WHERE A = \'" + value + "\'", db);', SQL),
        ("return Ok(db.T.FromSqlRaw($\"SELECT * FROM T WHERE A = '{value}'\"));", SQL),
        ('return Ok(db.Database.ExecuteSqlRaw("DELETE FROM T WHERE A = " + value));', SQL),
        ("command.CommandText = $@\"SELECT * FROM T WHERE A = '{value}'\";", SQL),
        ('return Ok(conn.Query<T>("SELECT * FROM T WHERE A = \'" + value + "\'"));', SQL),
        ('return Content("<p>" + value + "</p>", "text/html");', XSS),
        ("return View(new HtmlString(value));", XSS),
        ('Process.Start("cmd.exe", "/c dir " + value); return Ok();', COMMAND),
        ('start.Arguments = "-c \\"ls " + value + "\\""; return Ok();', COMMAND),
        ("Process.Start(value); return Ok();", COMMAND),
        ('return PhysicalFile(Path.Combine("/srv", value), "text/plain");', PATH),
        ("return Ok(System.IO.File.ReadAllText(value));", PATH),
        ("return Ok(await httpClient.GetStringAsync(value));", SSRF),
        ("return Ok(WebRequest.Create(value).GetResponse());", SSRF),
        ("return Redirect(value);", REDIRECT),
    ],
)
def test_dangerous_in_an_action(body, rule):
    assert rule in action(body)


@pytest.mark.parametrize(
    "body",
    [
        'var c = new SqlCommand("SELECT * FROM T WHERE A = @a", db);',
        'return Ok(db.T.FromSqlInterpolated($"SELECT * FROM T WHERE A = {value}"));',
        '_logger.LogWarning("SELECT * FROM T WHERE A = " + value); return Ok();',
        'throw new ArgumentException("delete from T where A = " + value);',
        "return LocalRedirect(value);",
        'return Ok(await httpClient.GetStringAsync("https://api.example.com/" + value));',
        "return Ok(await service.GetAsync(value));",
        'var s = new ProcessStartInfo("ping"); s.ArgumentList.Add(value); return Ok();',
        'return Ok(System.IO.File.ReadAllText(Path.Combine("/srv", Path.GetFileName(value))));',
    ],
)
def test_safe_in_an_action(body):
    assert action(body) == []


def test_request_values():
    code = (
        "public class Handler\n{\n    public void Run(HttpContext context)\n    {\n"
        '        var id = context.Request.Query["id"];\n'
        '        cmd.CommandText = "DELETE FROM T WHERE Id = " + id;\n    }\n}\n'
    )
    assert ids(code) == [SQL]


def test_minimal_api_parameters():
    code = (
        'app.MapGet("/t", (string name) =>\n'
        '    conn.Query<T>("SELECT * FROM T WHERE A = \'" + name + "\'"));\n'
    )
    assert ids(code) == [SQL]


def test_numbers_of_the_request_are_not_text():
    body = 'return Ok(System.IO.File.ReadAllText("/srv/" + id + ".txt"));'
    assert action(body, "[FromQuery] int id") == []
    assert PATH in action(body, "[FromQuery] string id")


@pytest.mark.parametrize(
    ("code", "rule"),
    [
        ("var f = new BinaryFormatter();", DESERIALIZATION),
        ("var s = new LosFormatter();", DESERIALIZATION),
        (
            "var o = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.Auto };",
            DESERIALIZATION,
        ),
        ("var x = new XmlSerializer(Type.GetType(name));", DESERIALIZATION),
        ("var s = new XmlReaderSettings { XmlResolver = new XmlUrlResolver() };", XXE),
        ("handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;", TLS),
        (
            "handler.ServerCertificateCustomValidationCallback ="
            " HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;",
            TLS,
        ),
        ("var h = MD5.HashData(Encoding.UTF8.GetBytes(password));", PASSWORD),
        ("var resetToken = new Random().Next().ToString();", TOKEN),
    ],
)
def test_settings(code, rule):
    assert rule in ids(f"public class A\n{{\n    void M()\n    {{\n        {code}\n    }}\n}}\n")


@pytest.mark.parametrize(
    "code",
    [
        "var s = new XmlReaderSettings\n"
        "{ DtdProcessing = DtdProcessing.Parse, XmlResolver = null };",
        "var o = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };",
        "var h = SHA256.HashData(content);",
        "var delay = new Random().Next(100);",
        'var path = @"C:\\data\\" + "x";',
    ],
)
def test_safe_settings(code):
    assert ids(f"public class A\n{{\n    void M()\n    {{\n        {code}\n    }}\n}}\n") == []


def test_settings_in_tests():
    code = "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;"
    assert ids(code, "tests/Api.Tests/ClientTests.cs") == []
