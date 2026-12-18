import base64
import binascii
import json

from cryptography.exceptions import InvalidTag

from backend.chat.crypto.aes import NONCE_SIZE, decrypt, encrypt

STORAGE_AAD = b"secure-communication-suite:message-storage:v1"
STORAGE_PREFIX = "v1:"


class StorageEncryptionError(ValueError):
    pass


def load_storage_key(encoded_key: str | None) -> bytes:
    if not encoded_key:
        raise StorageEncryptionError(
            "MESSAGE_STORAGE_KEY must be configured as a base64-encoded 32-byte key."
        )
    try:
        key = base64.b64decode(encoded_key, validate=True)
    except (ValueError, binascii.Error) as error:
        raise StorageEncryptionError(
            "MESSAGE_STORAGE_KEY must be valid base64."
        ) from error
    if len(key) != 32:
        raise StorageEncryptionError(
            "MESSAGE_STORAGE_KEY must decode to exactly 32 bytes."
        )
    return key


def encrypt_at_rest(payload: dict[str, str], key: bytes) -> str:
    plaintext = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    nonce, ciphertext = encrypt(plaintext, key, STORAGE_AAD)
    encoded = base64.b64encode(nonce + ciphertext).decode("ascii")
    return STORAGE_PREFIX + encoded


def decrypt_at_rest(value: str, key: bytes) -> dict[str, str]:
    if not value.startswith(STORAGE_PREFIX):
        raise StorageEncryptionError("Stored message has an unsupported format.")
    try:
        encrypted = base64.b64decode(value[len(STORAGE_PREFIX) :], validate=True)
        if len(encrypted) <= NONCE_SIZE:
            raise StorageEncryptionError("Stored message is truncated.")
        plaintext = decrypt(
            encrypted[NONCE_SIZE:],
            encrypted[:NONCE_SIZE],
            key,
            STORAGE_AAD,
        )
        payload = json.loads(plaintext)
    except (InvalidTag, ValueError, TypeError, binascii.Error, UnicodeDecodeError) as error:
        raise StorageEncryptionError(
            "Stored message could not be authenticated or decrypted."
        ) from error
    if not isinstance(payload, dict) or not all(
        isinstance(field, str) and isinstance(item, str)
        for field, item in payload.items()
    ):
        raise StorageEncryptionError("Stored message payload is invalid.")
    return payload
