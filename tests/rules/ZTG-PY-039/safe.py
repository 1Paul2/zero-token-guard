import secrets

from flask import Flask, redirect, session

app = Flask(__name__)
AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"


@app.get("/login/google")
def login():
    session["oauth_state"] = state = secrets.token_urlsafe(32)
    return redirect(f"{AUTHORIZE}?response_type=code&client_id={CLIENT_ID}&state={state}")
