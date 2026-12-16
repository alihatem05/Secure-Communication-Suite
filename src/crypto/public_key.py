"""Public key module: RSA-2048 with OAEP (encryption) and PSS (signatures)."""
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
 
KEY_BITS = 2048
 
 
def generate_keypair() -> RSA.RsaKey:
    """Return a new RSA private key (its .publickey() is the public half)."""
    return RSA.generate(KEY_BITS)
 
 
def export_public(key: RSA.RsaKey) -> bytes:
    return key.publickey().export_key("PEM")
 
 
def import_public(pem: bytes) -> RSA.RsaKey:
    return RSA.import_key(pem)
 
 
def encrypt(public_key: RSA.RsaKey, data: bytes) -> bytes:
    """RSA-OAEP encrypt small data, e.g. an AES session key (max ~190 bytes)."""
    return PKCS1_OAEP.new(public_key, hashAlgo=SHA256).encrypt(data)
 
 
def decrypt(private_key: RSA.RsaKey, ciphertext: bytes) -> bytes:
    """RSA-OAEP decrypt. Raises ValueError if the ciphertext is wrong."""
    return PKCS1_OAEP.new(private_key, hashAlgo=SHA256).decrypt(ciphertext)
 
 
def sign(private_key: RSA.RsaKey, message: bytes) -> bytes:
    """RSA-PSS signature over SHA-256(message)."""
    return pss.new(private_key).sign(SHA256.new(message))
 
 
def verify(public_key: RSA.RsaKey, message: bytes, signature: bytes) -> bool:
    """True if the signature is valid for this message and public key."""
    try:
        pss.new(public_key).verify(SHA256.new(message), signature)
        return True
    except (ValueError, TypeError):
        return False
 