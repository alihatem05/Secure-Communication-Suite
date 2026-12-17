import hashlib
import hmac
import os

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000
SALT_BYTES = 16
HASH_BYTES = 32
MIN_ITERATIONS = 1_000
MAX_ITERATIONS = 10_000_000


def hash_password(password: str, iterations: int | None = None) -> str:
    iterations = DEFAULT_ITERATIONS if iterations is None else iterations
    if (
        not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS
    ):
        raise ValueError(f"iterations must be between {MIN_ITERATIONS} and {MAX_ITERATIONS}")
    salt = os.urandom(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGORITHM}${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations_text, salt_hex, hash_hex = stored.split("$")
        if algorithm != ALGORITHM or not iterations_text.isdigit():
            return False
        iterations = int(iterations_text)
        if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
            return False
        if len(salt_hex) != 2 * SALT_BYTES or len(hash_hex) != 2 * HASH_BYTES:
            return False
        salt, expected = bytes.fromhex(salt_hex), bytes.fromhex(hash_hex)
        if len(salt) != SALT_BYTES or len(expected) != HASH_BYTES:
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    except (ValueError, TypeError, AttributeError, OverflowError, UnicodeError):
        return False
    return hmac.compare_digest(digest, expected)
