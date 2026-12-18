import requests


def weather(city):
    return requests.get("http://api.example.com/weather", params={"city": city}, timeout=10)
