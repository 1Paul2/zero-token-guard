from flask import Flask, request

app = Flask(__name__)


@app.post("/login")
def login():
    data = request.get_json()
    user = db.users.find_one({"email": data["email"], "password": data["password"]})
    return {"ok": user is not None}
