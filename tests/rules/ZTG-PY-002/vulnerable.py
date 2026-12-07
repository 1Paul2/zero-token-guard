from flask import request


def calculate():
    expression = request.args["expr"]
    return str(eval(expression))
