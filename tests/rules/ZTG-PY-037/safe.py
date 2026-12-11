from flask import Flask, request

app = Flask(__name__)


@app.post("/users")
def create():
    db.session.add(User(email=request.json["email"], name=request.json["name"]))
    db.session.commit()
    return {"ok": True}
