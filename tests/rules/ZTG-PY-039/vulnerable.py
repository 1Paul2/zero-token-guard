from flask import Flask, redirect

app = Flask(__name__)
AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"


@app.get("/login/google")
def login():
    return redirect(f"{AUTHORIZE}?response_type=code&client_id={CLIENT_ID}")
