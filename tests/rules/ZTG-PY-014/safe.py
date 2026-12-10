import hashlib


def store(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def checksum(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()
