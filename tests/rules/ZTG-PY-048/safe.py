from flask import request
from ldap3.utils.conv import escape_filter_chars


def find(connection):
    name = escape_filter_chars(request.args["name"])
    return connection.search("dc=example,dc=com", f"(uid={name})")
