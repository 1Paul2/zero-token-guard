import ast
import json


def parse(text):
    data = json.loads(text)
    numbers = ast.literal_eval("[1, 2, 3]")
    model.eval()  # a method called eval, not the builtin
    return data, numbers, eval("1 + 1")
