import csv

from flask import request


def clean(value):
    return "'" + value if value.startswith(("=", "+", "-", "@")) else value


def export(out):
    csv.writer(out).writerow([clean(request.form["name"]), clean(request.form["comment"])])
