from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/stripe", methods=["POST"])
def stripe_webhook():
    event = request.get_json(force=True)
    if event["type"] == "checkout.session.completed":
        activate_plan(event["data"]["object"]["client_reference_id"])
    return {"received": True}
