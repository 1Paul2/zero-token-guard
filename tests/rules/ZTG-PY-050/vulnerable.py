import csv

from flask import request


def export(out):
    csv.writer(out).writerow([request.form["name"], request.form["comment"]])
