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


def test_transport_envelope_wraps_and_authenticates_a_message(private_key):
    metadata = {
        "type": "message",
        "id": "message-1",
        "sender": "alice",
        "timestamp": "2026-12-17T20:45:00+00:00",
    }
    message = (
        '{"id":"message-1","sender":"alice",'
        '"text":"message for server"}'
    )
    payload = {
        **metadata,
        **encrypt_message(message, metadata, private_key.public_key()),
    }
    payload["digest"] = envelope_digest(payload, b"service HMAC key")

    assert message not in str(payload)
    assert verify_envelope_digest(payload, b"service HMAC key")
    assert decrypt_message(payload, private_key) == message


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
