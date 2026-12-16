"""Hashing module: SHA-256 digests and HMAC-SHA256 for message integrity."""
import hashlib
import hmac
 
 
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()
 
 
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
 
 
def fingerprint(public_key_pem: bytes) -> str:
    """Short, human-checkable fingerprint of a public key, e.g. 'ab12:cd34:...'."""
    digest = sha256_hex(public_key_pem)[:32]
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))
 
 
def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()
 
 
def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time check that `tag` is the HMAC of `data` under `key`."""
    return hmac.compare_digest(hmac_sha256(key, data), tag)
 