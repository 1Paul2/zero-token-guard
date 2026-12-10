from flask import Flask, render_template, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/hi")
def hi():
    name = escape(request.args.get("name"))
    return f"<h1>Hi {name}</h1>"


@app.route("/hello")
def hello():
    return render_template("hello.html", name=request.args.get("name"))
