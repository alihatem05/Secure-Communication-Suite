"""Password-based authentication service for the Secure Communication Suite (CSE461).

`AuthService` is the class the app calls:

- register: checks the password policy, then stores a salted PBKDF2-HMAC-SHA256 hash
  (see password_utils.py)
- login: verifies the password with account lockout after repeated failures, then
  issues a signed, expiring session token
- change_password, logout, and verify_token (call it on every protected request)

Quick use:

    from authentication import AuthService

    auth = AuthService(token_secret=SECRET)     # users saved in data/users.json

    user_id = auth.register("jana", "purple tiger river 42")
    token   = auth.login("jana", "purple tiger river 42")
    user_id = auth.verify_token(token)          # None if the token is invalid
    auth.logout(token)
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import replace

from . import password_utils
from .password_utils import hash_password, password_problems, verify_password
from .user_store import JsonUserStore, UserRecord, new_user_id


# ============================================================================
# Errors
# ============================================================================

class AuthError(Exception):
    """Base class for every authentication failure."""


class InvalidCredentials(AuthError):
    """Wrong username or password. One message for both, so attackers can't tell which."""


class AccountLocked(AuthError):
    """Too many failed attempts; the account is temporarily locked."""


class WeakPassword(AuthError):
    """The password does not meet the strength policy."""


class UserExists(AuthError):
    """The username is already taken."""



# ============================================================================
# Session tokens
# ============================================================================
# Signed, expiring session tokens (HMAC-SHA256), issued after a successful login.
#
# Format:  base64url(payload_json) . base64url(HMAC-SHA256(secret, payload_part))
#
# - Integrity/authenticity: only the server knows the secret, so nobody can forge
#   or modify a token (changing the user id breaks the HMAC).
# - Expiry: tokens stop working after `ttl_seconds`.
# - `jti` (random id) lets the server revoke a single token (logout).
# - `method` records how the user authenticated (always "password" in this module).

def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class TokenManager:
    def __init__(self, secret: bytes, ttl_seconds: int = 3600, clock=time.time):
        if len(secret) < 32:
            raise ValueError("token secret must be at least 32 bytes")
        self._secret = secret
        self._ttl = ttl_seconds
        self._clock = clock
        self._revoked: set[str] = set()

    def _sign(self, payload_part: str) -> str:
        return _b64e(hmac.new(self._secret, payload_part.encode("ascii"), hashlib.sha256).digest())

    def issue(self, user_id: str, method: str) -> str:
        now = int(self._clock())
        payload = {"sub": user_id, "method": method, "iat": now, "exp": now + self._ttl,
                   "jti": secrets.token_hex(8)}
        payload_part = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        return f"{payload_part}.{self._sign(payload_part)}"

    def decode(self, token: str) -> dict | None:
        """Return the payload if the token is genuine, unexpired and not revoked, else None."""
        try:
            payload_part, signature = token.split(".")
            if not hmac.compare_digest(signature, self._sign(payload_part)):
                return None
            payload = json.loads(_b64d(payload_part))
        except (ValueError, TypeError):
            return None
        if payload.get("exp", 0) <= self._clock() or payload.get("jti") in self._revoked:
            return None
        return payload

    def revoke(self, token: str) -> None:
        payload = self.decode(token)
        if payload:
            self._revoked.add(payload["jti"])



# ============================================================================
# AuthService: the class the app calls
# ============================================================================

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60

# Verified against when the username doesn't exist, so a login for an unknown user
# takes as long as one for a real user (no username enumeration by timing). Made on
# first use and again whenever DEFAULT_ITERATIONS changes, so its cost always matches
# a real user's hash.
_dummy_hashes: dict[int, str] = {}


def _dummy_hash() -> str:
    iterations = password_utils.DEFAULT_ITERATIONS
    if iterations not in _dummy_hashes:
        _dummy_hashes[iterations] = hash_password("dummy-password-for-timing", iterations)
    return _dummy_hashes[iterations]


class AuthService:
    def __init__(self, token_secret: bytes, store: JsonUserStore | None = None,
                 token_ttl_seconds: int = 3600,
                 max_failed_attempts: int = MAX_FAILED_ATTEMPTS,
                 lockout_seconds: int = LOCKOUT_SECONDS, clock=time.time):
        self.store = store if store is not None else JsonUserStore()
        self.tokens = TokenManager(token_secret, token_ttl_seconds, clock)
        self._max_failed = max_failed_attempts
        self._lockout = lockout_seconds
        self._clock = clock


    # ---------------------------------------------------------------- password-based
    def register(self, username: str, password: str) -> str:
        username = username.strip()
        if not username:
            raise InvalidCredentials("username is required")
        problems = password_problems(password, username)
        if problems:
            raise WeakPassword("password " + "; ".join(problems))
        if self.store.get(username) is not None:
            raise UserExists("username already taken")
        record = UserRecord(user_id=new_user_id(), username=username,
                            password_hash=hash_password(password))
        self.store.add(record)
        return record.user_id

    def _check_password(self, username: str, password: str) -> UserRecord:
        """Verify a password with lockout. Raises InvalidCredentials or AccountLocked."""
        user = self.store.get(username)
        if user is None:
            verify_password(password, _dummy_hash())
            raise InvalidCredentials("invalid username or password")
        now = self._clock()
        if user.locked_until > now:
            raise AccountLocked(f"account locked, try again in {int(user.locked_until - now) + 1} s")
        if not verify_password(password, user.password_hash):
            failed = user.failed_attempts + 1
            if failed >= self._max_failed:
                self.store.update(replace(user, failed_attempts=0, locked_until=now + self._lockout))
                raise AccountLocked("too many failed attempts, account locked")
            self.store.update(replace(user, failed_attempts=failed))
            raise InvalidCredentials("invalid username or password")
        if user.failed_attempts or user.locked_until:
            user = replace(user, failed_attempts=0, locked_until=0.0)
            self.store.update(user)
        return user

    def login(self, username: str, password: str) -> str:
        """Return a session token, or raise InvalidCredentials / AccountLocked."""
        user = self._check_password(username, password)
        return self.tokens.issue(user.user_id, method="password")

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        user = self._check_password(username, old_password)
        problems = password_problems(new_password, user.username)
        if problems:
            raise WeakPassword("password " + "; ".join(problems))
        self.store.update(replace(user, password_hash=hash_password(new_password)))

    # ---------------------------------------------------------------- sessions
    def verify_token(self, token: str) -> str | None:
        """Return the user id for a valid token, else None. Use on every protected request."""
        payload = self.tokens.decode(token)
        if payload is None or self.store.get_by_id(payload["sub"]) is None:
            return None
        return payload["sub"]

    def token_info(self, token: str) -> dict | None:
        """Full token payload (user id, login method, expiry) or None."""
        return self.tokens.decode(token)

    def logout(self, token: str) -> None:
        self.tokens.revoke(token)
