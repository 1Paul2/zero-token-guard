from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = b"0123456789abcdef0123456789abcdef"


def encrypt(nonce, data):
    return AESGCM(KEY).encrypt(nonce, data, None)
