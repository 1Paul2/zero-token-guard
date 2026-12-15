import logging

from flask import request


def login():
    logging.info("login failed for " + request.form["user"])
