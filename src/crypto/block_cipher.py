"""Block cipher module: AES-256-GCM (authenticated symmetric encryption)."""
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
 
KEY_BYTES = 32      # AES-256
NONCE_BYTES = 12    # recommended size for GCM
TAG_BYTES = 16
 
 
def generate_key() -> bytes:
    """Return a new random AES-256 key."""
    return get_random_bytes(KEY_BYTES)
 
 
def encrypt(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> bytes:
    """Encrypt and authenticate. Returns nonce + tag + ciphertext as one blob.
 
    A fresh random nonce is used every call (never reuse a nonce with the same key).
    `associated_data` is authenticated but not encrypted (e.g. a message header).
    """
    nonce = get_random_bytes(NONCE_BYTES)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_BYTES)
    cipher.update(associated_data)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ciphertext
 
 
def decrypt(key: bytes, blob: bytes, associated_data: bytes = b"") -> bytes:
    """Decrypt a blob from encrypt(). Raises ValueError if it was tampered with."""
    if len(blob) < NONCE_BYTES + TAG_BYTES:
        raise ValueError("ciphertext too short")
    nonce = blob[:NONCE_BYTES]
    tag = blob[NONCE_BYTES:NONCE_BYTES + TAG_BYTES]
    ciphertext = blob[NONCE_BYTES + TAG_BYTES:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_BYTES)
    cipher.update(associated_data)
    return cipher.decrypt_and_verify(ciphertext, tag)   # ValueError on bad tag
 