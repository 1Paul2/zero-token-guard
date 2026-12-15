import requests


def login(user, password):
    data = {"user": user, "password": password}
    return requests.post("http://api.example.com/login", json=data, timeout=10)
