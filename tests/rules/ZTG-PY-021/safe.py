import re

from flask import request


def search(text):
    return re.search(re.escape(request.args["q"]), text)
