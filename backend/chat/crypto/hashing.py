import hmac
import json
from typing import Any

DIGEST_FIELDS = ("type", "id", "sender", "text", "timestamp")
ENVELOPE_DIGEST_FIELDS = (
    "type",
    "id",
    "sender",
    "timestamp",
    "encrypted_key",
    "nonce",
    "ciphertext",
)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, "sha256").digest()


def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(hmac_sha256(key, data), tag)


def _canonical_message(fields: dict[str, Any]) -> bytes | None:
    values = [fields.get(name) for name in DIGEST_FIELDS]
    if not all(isinstance(value, str) for value in values):
        return None
    canonical = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
    return canonical.encode("utf-8")


def message_digest(fields: dict[str, Any], key: bytes) -> str | None:
    canonical = _canonical_message(fields)
    return hmac_sha256(key, canonical).hex() if canonical is not None else None


def verify_message_digest(event: dict[str, Any], key: bytes) -> bool:
    canonical = _canonical_message(event)
    received = event.get("digest")
    if canonical is None or not isinstance(received, str) or len(received) != 64:
        return False
    try:
        tag = bytes.fromhex(received)
    except ValueError:
        return False
    return verify_hmac(key, canonical, tag)


def envelope_digest(fields: dict[str, Any], key: bytes) -> str | None:
    values = [fields.get(name) for name in ENVELOPE_DIGEST_FIELDS]
    if not all(isinstance(value, str) for value in values):
        return None
    canonical = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
    return hmac_sha256(key, canonical.encode("utf-8")).hex()


def verify_envelope_digest(event: dict[str, Any], key: bytes) -> bool:
    received = event.get("digest")
    if not isinstance(received, str) or len(received) != 64:
        return False
    expected = envelope_digest(event, key)
    if expected is None:
        return False
    try:
        return hmac.compare_digest(bytes.fromhex(expected), bytes.fromhex(received))
    except ValueError:
        return False


def inbox_request_digest(username: str, key: bytes) -> str:
    return hmac_sha256(
        key,
        f"message-inbox:{username}".encode("utf-8"),
    ).hex()


def verify_inbox_request(username: str, received: str, key: bytes) -> bool:
    if len(received) != 64:
        return False
    try:
        tag = bytes.fromhex(received)
    except ValueError:
        return False
    expected = bytes.fromhex(inbox_request_digest(username, key))
    return hmac.compare_digest(expected, tag)