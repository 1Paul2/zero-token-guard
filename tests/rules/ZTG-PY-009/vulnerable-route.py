from flask import Flask, send_file

app = Flask(__name__)


@app.route("/files/<path:name>")
def download(name):
    return send_file(f"uploads/{name}")
