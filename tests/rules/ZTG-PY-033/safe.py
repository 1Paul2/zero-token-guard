import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = bytes.fromhex(os.environ["DATA_KEY"])


def encrypt(nonce, data):
    return AESGCM(KEY).encrypt(nonce, data, None)
