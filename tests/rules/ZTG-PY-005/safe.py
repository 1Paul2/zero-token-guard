import json

import yaml


def load(blob, text):
    return json.loads(blob), yaml.safe_load(text), yaml.load(text, Loader=yaml.SafeLoader)
