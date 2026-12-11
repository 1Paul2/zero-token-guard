from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.route("/account", methods=["POST"])
@login_required
def account():
    return save_account()


@app.route("/admin/delete/<int:user_id>", methods=["POST"])
@login_required
def delete_user(user_id):
    return remove(user_id)
