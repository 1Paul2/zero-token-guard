import requests


def weather(city):
    return requests.get("https://api.example.com/weather", params={"city": city}, timeout=10)
