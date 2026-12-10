import hashlib
import hmac

from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/github", methods=["POST"])
def github_webhook():
    expected = "sha256=" + hmac.new(
        SECRET, request.get_data(), hashlib.sha256
    ).hexdigest()
    signature = request.headers.get("X-Hub-Signature-256", "")
    if not hmac.compare_digest(signature, expected):
        return {"error": "bad signature"}, 401
    if request.headers.get("X-GitHub-Event") == "push":
        on_push(request.get_json(force=True))
    return {"received": True}
