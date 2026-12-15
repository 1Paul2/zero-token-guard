import requests


def rate():
    return requests.get("https://api.example.com/rate").json()
