import hashlib
import hmac
from flask import Flask, abort, request

app = Flask(__name__)


@app.post("/webhook")
def webhook():
    expected = hmac.new(KEY, request.data, hashlib.sha256).hexdigest()
    if request.headers.get("X-Signature") != expected:
        abort(401)
    return "ok"
