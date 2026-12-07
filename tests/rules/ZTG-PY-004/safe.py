import requests


def fetch(url):
    return requests.get(url, verify="certs/internal-ca.pem", timeout=10)
