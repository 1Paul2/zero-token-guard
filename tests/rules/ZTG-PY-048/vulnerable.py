from flask import request


def find(connection):
    name = request.args["name"]
    return connection.search("dc=example,dc=com", f"(uid={name})")
