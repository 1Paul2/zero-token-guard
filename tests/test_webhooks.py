"""Webhooks that do not check who sends the message (#208)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, PythonRulesDetector, SourceFile


def js(code, name="app/api/stripe/route.ts"):
    findings = JavaScriptRulesDetector().scan(SourceFile(Path(name), code))
    return [(f.rule_id, f.line) for f in findings]


def python(code, name="views.py"):
    findings = PythonRulesDetector().scan(SourceFile(Path(name), code))
    return [(f.rule_id, f.line) for f in findings]


NEXT = (
    "export async function POST(request: Request) {\n"
    "  const event = await request.json();\n"
    "  switch (event.type) {\n"
    "    case 'EVENT':\n"
    "      await activate(event.data);\n"
    "  }\n"
    "}\n"
)
EVENTS = [
    "checkout.session.completed",
    "invoice.paid",
    "customer.subscription.deleted",
    "payment_intent.succeeded",
    "PAYMENT.CAPTURE.COMPLETED",
    "transaction.completed",
    "payment.captured",
    "subscription_created",
]


@pytest.mark.parametrize("event", EVENTS)
def test_js_payment_events(event):
    assert js(NEXT.replace("EVENT", event)) == [("ZTG-JS-046", 2)]


@pytest.mark.parametrize("event", EVENTS)
def test_python_payment_events(event):
    code = f"def hook(request):\n    e = json.loads(request.body)\n    if e['type'] == '{event}':\n"
    assert python(code + "        activate(e)\n") == [("ZTG-PY-044", 2)]


@pytest.mark.parametrize(
    "code",
    [
        "app.post('/pay', (req, res) => {\n  if (req.body.type === 'invoice.paid') pay();\n});",
        "app.post('/pay', async (c) => {\n  const e = await c.req.json();\n"
        "  if (e.type == 'invoice.paid') pay();\n});",
        "router.post('/pay', (ctx) => {\n  const e = ctx.request.body;\n"
        "  if (e.type === 'invoice.paid') pay();\n});",
        # the login of another route of the file says nothing about the webhook
        "app.post('/pay', (req) => {\n  if (req.body.type === 'invoice.paid') pay();\n});\n"
        "app.get('/me', (req) => jwt.verify(req.cookies.a, KEY, { algorithms: ['HS256'] }));",
    ],
)
def test_js_frameworks(code):
    assert js(code, "server.js") == [("ZTG-JS-046", 2)]


@pytest.mark.parametrize(
    "check",
    [
        "const ok = verifySignature(request);",
        "new Webhook(WEBHOOK_SECRET).verify(body, headers);",
        "if (request.headers.get('authorization') !== KEY) return denied();",
        "await stripe.events.retrieve(event.id);",
        "crypto.createHmac('sha256', KEY);",
        "paddle.webhooks.unmarshal(body, KEY, sent);",
        "if (url.searchParams.get('secret') !== KEY) return denied();",
    ],
)
def test_js_checks_of_the_sender(check):
    code = NEXT.replace("EVENT", "invoice.paid")
    assert js(code.replace("  switch", f"  {check}\n  switch")) == []
    assert js(code.replace("  switch", f"  // {check}\n  switch")) == [("ZTG-JS-046", 2)]


def test_js_code_that_is_not_a_webhook():
    # events already checked by another file, or names of events that are sent or shown
    assert (
        js("export function handle(event) {\n  if (event.type === 'invoice.paid') pay();\n}") == []
    )
    assert js("const body = req.body;\nlog('invoice.paid');") == []
    assert js(NEXT.replace("EVENT", "invoice.paid"), "tests/route.ts") == []
    assert js(NEXT.replace("EVENT", "note.created"), "app/api/notes/route.ts") == []


def test_js_other_webhooks_are_medium():
    code = NEXT.replace("EVENT", "user.created")
    assert js(code, "app/api/webhooks/clerk/route.ts") == [("ZTG-JS-047", 2)]
    # the page where the users of the site write down their webhooks
    mine = code.replace("  switch", "  const session = await auth();\n  switch")
    assert js(mine, "app/api/webhooks/route.ts") == []
    other = "app.post('/notes', (req) => {\n  if (req.body.action === 'add') add();\n});"
    assert js(other, "webhooks/server.js") == []
    assert js(other.replace("/notes", "/webhook"), "server.js") == [("ZTG-JS-047", 2)]


@pytest.mark.parametrize(
    "start",
    [
        "@app.post('/pay')\ndef pay():\n    event = request.get_json()\n",
        "@app.post('/pay')\nasync def pay(request: Request):\n    event = await request.json()\n",
        "class Pay(APIView):\n  def post(self, request):\n    event = request.data\n",
    ],
)
def test_python_frameworks(start):
    body = "    if event['type'] in ('invoice.paid', 'invoice.updated'):\n        activate(event)\n"
    assert python(start + body) == [("ZTG-PY-044", 3)]
    assert python(start + "    check_signature(request)\n" + body) == []


def test_python_fastapi_body_parameter():
    code = (
        "@app.post('/pay')\nasync def pay(event: dict):\n"
        "    match event['type']:\n        case 'invoice.paid':\n            activate(event)\n"
    )
    assert python(code) == [("ZTG-PY-044", 2)]


def test_python_a_text_that_mentions_the_signature_is_not_a_check():
    code = (
        "def pay(request):\n    '''TODO: check the signature'''\n"
        "    event = json.loads(request.body)\n    if event['type'] == 'invoice.paid':\n"
        "        activate(event)\n"
    )
    assert python(code) == [("ZTG-PY-044", 3)]


def test_python_other_webhooks_are_medium():
    code = (
        "@app.post('/webhooks/github')\ndef github():\n    event = request.json\n"
        "    if event.get('action') == 'opened':\n        build(event)\n"
    )
    assert python(code) == [("ZTG-PY-045", 3)]
    assert python(code.replace("/webhooks/github", "/notes")) == []
    assert python(code.replace("def github", "@login_required\ndef github")) == []
    assert python(code.replace("event.get('action')", "event.get('title')")) == []
