import re

from flask import abort, request

NAME = re.compile(r"^\w+(\s\w+)*$")


def rename():
    name = request.form["name"]
    if not NAME.match(name):
        abort(400)
    return save(name)
