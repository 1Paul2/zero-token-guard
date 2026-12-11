from flask import Flask, request

app = Flask(__name__)


@app.route("/webhook/github", methods=["POST"])
def github_webhook():
    event = request.headers.get("X-GitHub-Event")
    if event == "push":
        on_push(request.get_json(force=True))
    return {"received": True}
