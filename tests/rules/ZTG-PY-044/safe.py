import os

import stripe
from flask import Flask, request

app = Flask(__name__)


@app.post("/stripe/webhook")
def stripe_webhook():
    signature = request.headers["Stripe-Signature"]
    event = stripe.Webhook.construct_event(
        request.data, signature, os.environ["STRIPE_WEBHOOK_SECRET"]
    )
    if event["type"] == "checkout.session.completed":
        activate_plan(event["data"]["object"]["client_reference_id"])
    return "", 204
