from flask import request
from lxml import etree

TREE = etree.parse("users.xml")


def find():
    name = request.args["name"]
    return len(TREE.xpath(f"//user[@name='{name}']"))
