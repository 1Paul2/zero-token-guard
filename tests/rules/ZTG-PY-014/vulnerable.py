import hashlib


def store(password, salt):
    return hashlib.sha256((salt + password).encode()).hexdigest()
