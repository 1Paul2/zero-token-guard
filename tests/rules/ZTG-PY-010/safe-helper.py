import requests
from flask import Flask

app = Flask(__name__)


def fetch(address):
    return requests.get(address, timeout=5).text


@app.get("/status")
def status():
    return fetch("https://status.example.com/")
