from flask import request
from lxml import etree

TREE = etree.parse("users.xml")


def find():
    name = request.args["name"]
    return len(TREE.xpath("//user[@name=$name]", name=name))
