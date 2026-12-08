import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/users")
def user():
    user_id = request.args["id"]
    return requests.get(f"https://api.example.com/users/{user_id}", timeout=5).json()
