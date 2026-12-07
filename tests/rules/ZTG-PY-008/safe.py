import logging
import uuid

from flask import Flask, jsonify

app = Flask(__name__)
logger = logging.getLogger(__name__)


@app.route("/orders/<int:order_id>")
def order(order_id):
    try:
        return jsonify(load_order(order_id))
    except Exception:
        error_id = uuid.uuid4().hex
        logger.exception("order %s failed (error %s)", order_id, error_id)
        return jsonify(error="internal error", id=error_id), 500
