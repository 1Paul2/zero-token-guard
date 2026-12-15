"""What a webhook looks like, and how a program checks who sends the message (#208).

The address of a webhook is public. A provider such as Stripe signs each message, and a program
that does not check the signature believes anyone who writes "the payment was completed".
"""

from __future__ import annotations

import re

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
