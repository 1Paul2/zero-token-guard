import stripe
from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/stripe", methods=["POST"])
def stripe_webhook():
    event = stripe.Webhook.construct_event(
        request.get_data(as_text=True),
        request.headers.get("Stripe-Signature"),
        SECRET,
    )
    if event["type"] == "checkout.session.completed":
        activate_plan(event["data"]["object"]["client_reference_id"])
    return {"received": True}
