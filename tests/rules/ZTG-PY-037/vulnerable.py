from flask import Flask, request

app = Flask(__name__)


@app.post("/users")
def create():
    db.session.add(User(**request.json))
    db.session.commit()
    return {"ok": True}
