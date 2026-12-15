import logging

from flask import request


def audit():
    logging.info("request %s", dict(request.headers))
