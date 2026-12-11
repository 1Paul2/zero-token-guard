import requests
from flask import Flask, request

app = Flask(__name__)


def fetch(address):
    return requests.get(address, timeout=5).text


@app.get("/preview")
def preview():
    return fetch(request.args["url"])
