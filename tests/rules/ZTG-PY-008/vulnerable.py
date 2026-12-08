import traceback

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/orders/<int:order_id>")
def order(order_id):
    try:
        return jsonify(load_order(order_id))
    except Exception:
        return jsonify(error=traceback.format_exc()), 500
