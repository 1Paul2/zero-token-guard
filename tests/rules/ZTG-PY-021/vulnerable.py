import re

from flask import request


def search(text):
    return re.search(request.args["q"], text)
