from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

RSA_KEY_SIZE = 3072

def generate_private_key() -> RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)


def serialize_private_key(private_key: RSAPrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key(private_key_pem: bytes) -> RSAPrivateKey:
    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem,
            password=None,
        )
    except (TypeError, ValueError) as error:
        raise ValueError("The stored RSA private key is invalid.") from error
    if not isinstance(private_key, RSAPrivateKey):
        raise ValueError("The stored key is not an RSA private key.")
    return private_key


def load_public_key(public_key_pem: bytes) -> RSAPublicKey:
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
    except (TypeError, ValueError) as error:
        raise ValueError("The server RSA public key is invalid.") from error
    if not isinstance(public_key, RSAPublicKey):
        raise ValueError("The server key is not an RSA public key.")
    if public_key.key_size != RSA_KEY_SIZE:
        raise ValueError("RSA public keys must be 3072 bits.")
    return public_key


def serialize_public_key(public_key: RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def encrypt_key(public_key: RSAPublicKey, key: bytes) -> bytes:
    return public_key.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decrypt_key(private_key: RSAPrivateKey, encrypted_key: bytes) -> bytes:
    return private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
