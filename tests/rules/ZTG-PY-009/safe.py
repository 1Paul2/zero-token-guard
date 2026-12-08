from flask import Flask, request, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
REPORTS = "/srv/reports"


@app.route("/reports")
def report():
    name = secure_filename(request.args.get("name", ""))
    return send_from_directory(REPORTS, name)
