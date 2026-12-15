"""Password hashing and password-strength policy (PBKDF2-HMAC-SHA256)."""
import hashlib
import hmac
import os


# ============================================================================
# Password hashing
# ============================================================================
# Password hashing with a per-user random salt and PBKDF2-HMAC-SHA256.
#
# Stored format:  pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
#
# Why this is secure:
# - Salt (16 random bytes per user): identical passwords get different hashes, and
#   precomputed rainbow tables are useless.
# - PBKDF2 with 600,000 iterations (the OWASP Password Storage Cheat Sheet value for
#   PBKDF2-HMAC-SHA256): each guess is expensive, which makes offline brute force
#   after a database leak slow.
# - Constant-time comparison (hmac.compare_digest): no timing side channel.
# - The iteration count is stored with the hash, so it can be raised later without
#   breaking existing accounts.
# - Malformed stored records (wrong format, absurd iteration count, wrong salt or
#   hash length, None) are rejected before PBKDF2 runs: verify returns False and
#   never raises, so a corrupted users.json can't crash login or be used to make the
#   server run a huge PBKDF2.

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000
SALT_BYTES = 16
HASH_BYTES = 32                 # SHA-256 output size
# Range of iteration counts accepted from a stored record. The low end lets tests use
# a fast count; the high end stops a tampered record from making one login take minutes.
MIN_ITERATIONS = 1_000
MAX_ITERATIONS = 10_000_000


def hash_password(password: str, iterations: int | None = None) -> str:
    """Hash a password. `iterations` defaults to DEFAULT_ITERATIONS (read at call time)."""
    iterations = DEFAULT_ITERATIONS if iterations is None else iterations
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"iterations must be between {MIN_ITERATIONS} and {MAX_ITERATIONS}")
    salt = os.urandom(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGORITHM}${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """True only if `stored` is a well-formed hash of `password`. Never raises."""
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
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return False
    return hmac.compare_digest(digest, expected)


# ============================================================================
# Password policy (NIST SP 800-63B style)
# ============================================================================
# - Length is what matters: at least 15 characters for password-only login, and long
#   passphrases (up to 128 characters) are allowed.
# - No composition rules (no forced uppercase / digit / symbol): they push people to
#   predictable patterns like "Password1!" without adding real strength.
# - Blocklist: commonly used passwords, very repetitive ones, and passwords that
#   contain the username are refused. A larger breach list can be added to
#   COMMON_PASSWORDS without changing anything else.

MIN_LENGTH = 15
MAX_LENGTH = 128
MIN_DISTINCT_CHARACTERS = 5

COMMON_PASSWORDS = frozenset({
    "123456789012345", "1234567890123456", "12345678901234567890",
    "111111111111111", "000000000000000",
    "passwordpassword", "password1234567", "password12345678", "passwordpassword1",
    "qwertyuiopasdfg", "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "1qaz2wsx3edc4rfv",
    "1q2w3e4r5t6y7u8i", "qazwsxedcrfvtgb", "zaq12wsxcde34rfv",
    "iloveyouiloveyou", "letmeinletmein", "welcomewelcome", "abcdefghijklmno",
    "abcdefghijklmnop", "abc123abc123abc", "changemechangeme", "adminadminadmin",
    "administrator123", "correcthorsebatterystaple", "correct horse battery staple",
    "thequickbrownfox", "the quick brown fox", "trustno1trustno1", "football12345678",
    "baseball12345678", "superman12345678", "princess12345678", "sunshine12345678",
    "monkey1234567890", "dragon1234567890", "secure communication suite",
    "securecommunicationsuite",
})


def password_problems(password: str, username: str | None = None) -> list[str]:
    """Return the policy rules the password breaks, as short phrases (empty = acceptable)."""
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        problems.append(f"must be at most {MAX_LENGTH} characters")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        problems.append("is a commonly used password")
    if len(set(lowered)) < MIN_DISTINCT_CHARACTERS:
        problems.append("is too repetitive")
    if username and len(username.strip()) >= 3 and username.strip().lower() in lowered:
        problems.append("must not contain the username")
    return problems
