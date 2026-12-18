import pytest

from backend.chat.crypto.envelope import (
    EnvelopeError,
    decrypt_message,
    encrypt_message,
)
from backend.chat.crypto.hashing import envelope_digest, verify_envelope_digest
from backend.chat.crypto.rsa import generate_private_key


@pytest.fixture(scope="module")
def private_key():
    return generate_private_key()


def test_transport_envelope_wraps_and_authenticates_the_user_ciphertext(private_key):
    metadata = {
        "type": "message",
        "id": "message-1",
        "sender": "alice",
        "timestamp": "2026-12-17T20:45:00+00:00",
    }
    user_ciphertext = (
        '{"id":"message-1","sender":"alice","recipient":"bob",'
        '"ciphertext":"not plaintext"}'
    )
    payload = {
        **metadata,
        **encrypt_message(user_ciphertext, metadata, private_key.public_key()),
    }
    payload["digest"] = envelope_digest(payload, b"service HMAC key")

    assert user_ciphertext not in str(payload)
    assert verify_envelope_digest(payload, b"service HMAC key")
    assert decrypt_message(payload, private_key) == user_ciphertext


def test_transport_envelope_rejects_tampering(private_key):
    metadata = {
        "type": "message",
        "id": "message-2",
        "sender": "alice",
        "timestamp": "2026-12-17T20:45:00+00:00",
    }
    payload = {
        **metadata,
        **encrypt_message("encrypted payload", metadata, private_key.public_key()),
    }
    payload["digest"] = envelope_digest(payload, b"service HMAC key")
    altered = {**payload, "sender": "mallory"}

    assert not verify_envelope_digest(altered, b"service HMAC key")
    with pytest.raises(EnvelopeError):
        decrypt_message(altered, private_key)
