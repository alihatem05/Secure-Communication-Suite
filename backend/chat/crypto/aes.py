import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32
NONCE_SIZE = 12

def generate_key() -> bytes:
    return os.urandom(KEY_SIZE)

def encrypt(plaintext: bytes, key: bytes, associated_data: bytes) -> tuple[bytes, bytes]:
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key.")
    nonce = os.urandom(NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, associated_data)


def decrypt(
    ciphertext: bytes,
    nonce: bytes,
    key: bytes,
    associated_data: bytes,
) -> bytes:
    if len(key) != KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("AES-GCM requires a 12-byte nonce.")
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
