import random
import secrets


def make_reset_token():
    return secrets.token_urlsafe(32)


def retry_delay(attempt):
    return 2**attempt + random.random()
