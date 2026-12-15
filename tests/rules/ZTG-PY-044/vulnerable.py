from flask import Flask, request

app = Flask(__name__)


@app.post("/stripe/webhook")
def stripe_webhook():
    event = request.get_json()
    if event["type"] == "checkout.session.completed":
        activate_plan(event["data"]["object"]["client_reference_id"])
    return "", 204
