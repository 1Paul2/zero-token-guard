from flask import Flask, request

app = Flask(__name__)


@app.post("/login")
def login():
    data = request.get_json()
    user = db.users.find_one({"email": str(data["email"])})
    return {"ok": user is not None and check_password(user, str(data["password"]))}
