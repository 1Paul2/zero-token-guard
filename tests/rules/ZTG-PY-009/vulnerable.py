import os

from flask import Flask, request, send_file

app = Flask(__name__)
REPORTS = "/srv/reports"


@app.route("/reports")
def report():
    name = request.args.get("name")
    return send_file(os.path.join(REPORTS, name))
