import ssl

import requests


def fetch(url):
    context = ssl._create_unverified_context()
    return requests.get(url, verify=False, timeout=10), context
