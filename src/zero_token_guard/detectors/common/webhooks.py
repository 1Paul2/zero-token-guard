"""What a webhook looks like, and how a program checks who sends the message (#208).

The address of a webhook is public. A provider such as Stripe signs each message, and a program
that does not check the signature believes anyone who writes "the payment was completed".
"""

from __future__ import annotations

import re

#: Events of payment providers: Stripe, PayPal, Paddle, Razorpay and Lemon Squeezy.
PAYMENT_EVENT = re.compile(
    r"(?:checkout\.session|invoice|customer\.subscription|payment_intent|charge)\.[a-z_.]+"
    r"|(?:PAYMENT\.(?:CAPTURE|SALE)|CHECKOUT\.ORDER|BILLING\.SUBSCRIPTION)\.[A-Z.]+"
    r"|transaction\.(?:completed|paid)|subscription\.(?:activated|charged|canceled|cancelled)"
    r"|payment\.captured|order\.paid|(?:order|subscription)_created|subscription_payment_success"
)
#: A check of the sender: the signature, a secret shared with the provider, or asking the
#: provider for the event again (`stripe.events.retrieve(event.id)`).
CHECK = re.compile(
    r"constructEvent|construct_event|signature|hmac|timingSafeEqual|compare_digest|svix"
    r"|(?<![a-z])secret(?![a-z_])|webhook\w*(?:secret|key|token)|signing_?(?:secret|key)"
    r"|events?\s*\.\s*retrieve|unmarshal|unwrap|validate_?(?:event|webhook|request)|x-hub"
    r"|\bauthorization\b|safe_?(?:equal|compare)|constant_time"
    r"|(?<!jwt\.)verif(?!\w*_?(?:token|password|email|user|code|otp|account)|ied)",
    re.IGNORECASE,
)
#: `webhook`, `stripe-webhooks`, `hooks` in the path of a file or in an address.
WEBHOOK_PLACE = re.compile(r"web_?-?hooks?(?![a-z])|(?<![a-z])hooks?/", re.IGNORECASE)
