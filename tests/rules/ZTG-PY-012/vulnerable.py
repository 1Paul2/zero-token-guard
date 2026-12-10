from flask import Flask, request

app = Flask(__name__)


@app.route("/hi")
def hi():
    name = request.args.get("name")
    return f"<h1>Hi {name}</h1>"
