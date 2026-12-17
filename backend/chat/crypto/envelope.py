import base64
import binascii
import json

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from backend.chat.crypto.aes import decrypt, encrypt, generate_key
from backend.chat.crypto.rsa import decrypt_key, encrypt_key

ASSOCIATED_DATA_FIELDS = ("type", "id", "sender", "timestamp")


class EnvelopeError(ValueError):
    pass


def _associated_data(fields: dict[str, object]) -> bytes:
    values = [fields.get(name) for name in ASSOCIATED_DATA_FIELDS]
    if not all(isinstance(value, str) for value in values):
        raise EnvelopeError("Message metadata is invalid.")
    return json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def encrypt_message(
    text: str,
    fields: dict[str, object],
    public_key: RSAPublicKey,
) -> dict[str, str]:
    if not isinstance(text, str):
        raise EnvelopeError("Message text must be a string.")
    key = generate_key()
    nonce, ciphertext = encrypt(
        text.encode("utf-8"),
        key,
        _associated_data(fields),
    )
    encrypted_key = encrypt_key(public_key, key)
    return {
        "encrypted_key": base64.b64encode(encrypted_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_message(
    envelope: dict[str, object],
    private_key: RSAPrivateKey,
) -> str:
    encoded_values = [
        envelope.get("encrypted_key"),
        envelope.get("nonce"),
        envelope.get("ciphertext"),
    ]
    if not all(isinstance(value, str) for value in encoded_values):
        raise EnvelopeError("Encrypted message fields are invalid.")

    try:
        encrypted_key_value, nonce_value, ciphertext_value = encoded_values
        encrypted_key = _decode_field(encrypted_key_value)
        nonce = _decode_field(nonce_value)
        ciphertext = _decode_field(ciphertext_value)
        key = decrypt_key(private_key, encrypted_key)
        plaintext = decrypt(
            ciphertext,
            nonce,
            key,
            _associated_data(envelope),
        )
        return plaintext.decode("utf-8")
    except (
        InvalidTag,
        ValueError,
        TypeError,
        binascii.Error,
        UnicodeDecodeError,
    ) as error:
        raise EnvelopeError(
            "Encrypted message could not be authenticated or decrypted."
        ) from error


def _decode_field(value: object) -> bytes:
    if not isinstance(value, str):
        raise EnvelopeError("Encrypted message fields are invalid.")
    return base64.b64decode(value, validate=True)
