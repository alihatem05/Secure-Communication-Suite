import hmac
import json
from typing import Any

DIGEST_FIELDS = ("type", "id", "sender", "text", "timestamp")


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