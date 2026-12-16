import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from dataclasses import replace
 
from . import password_utils
from .password_utils import hash_password, password_problems, verify_password
from .user_store import JsonUserStore, UserRecord, new_user_id
 
 
# Errors
 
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


class InvalidUsername(AuthError):
    """The username breaks the naming rules (see USERNAME_RULE)."""


# Usernames: 3-32 characters, lowercase a-z, digits, "_", "." and "-" only.
# Names are lowercased first, so "Alice" and "alice" are the same account, and
# look-alike Unicode letters (e.g. a full-width or Cyrillic "alice") or "../x" are refused.
USERNAME_RULE = re.compile(r"^[a-z0-9_.-]{3,32}$")


def normalize_username(username) -> str:
    """Strip spaces and lowercase. Returns "" for anything that isn't a string."""
    return username.strip().lower() if isinstance(username, str) else ""
 
 
 
# Session tokens

def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
 
 
def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
 
 
def _payload_is_valid(payload) -> bool:
    return (isinstance(payload, dict)
            and isinstance(payload.get("sub"), str)
            and isinstance(payload.get("jti"), str)
            and isinstance(payload.get("method"), str)
            and all(isinstance(payload.get(k), int) and not isinstance(payload.get(k), bool)
                    for k in ("iat", "exp", "ver")))
 
 
class TokenManager:
    def __init__(self, secret: bytes, ttl_seconds: int = 3600, clock=time.time):
        if len(secret) < 32:
            raise ValueError("token secret must be at least 32 bytes")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._secret = secret
        self._ttl = ttl_seconds
        self._clock = clock
        self._revoked: set[str] = set()
 
    def _sign(self, payload_part: str) -> str:
        return _b64e(hmac.new(self._secret, payload_part.encode("ascii"), hashlib.sha256).digest())
 
    def issue(self, user_id: str, method: str, session_version: int = 0) -> str:
        now = int(self._clock())
        payload = {"sub": user_id, "method": method, "iat": now, "exp": now + self._ttl,
                   "jti": secrets.token_hex(16), "ver": session_version}
        payload_part = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        return f"{payload_part}.{self._sign(payload_part)}"
 
    def decode(self, token: str) -> dict | None:
        """Return the payload if the token is genuine, unexpired and not revoked, else None."""
        if not isinstance(token, str):
            return None
        try:
            payload_part, signature = token.split(".")
            if not hmac.compare_digest(signature, self._sign(payload_part)):
                return None
            payload = json.loads(_b64d(payload_part))
        except (ValueError, TypeError, UnicodeError):
            return None
        if not _payload_is_valid(payload):
            return None
        if payload["exp"] <= self._clock() or payload["jti"] in self._revoked:
            return None
        return payload
 
    def revoke(self, token: str) -> None:
        payload = self.decode(token)
        if payload:
            self._revoked.add(payload["jti"])
 
 
 
# AuthService: the class the app calls
 
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60
 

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
        if max_failed_attempts <= 0:
            raise ValueError("max_failed_attempts must be positive")
        if lockout_seconds <= 0:
            raise ValueError("lockout_seconds must be positive")
        self.store = store if store is not None else JsonUserStore()
        # One lock around each whole read-verify-update, so two simultaneous logins
        # can't both read the same failed-attempt count (covers one server process).
        self._lock = threading.RLock()
        self.tokens = TokenManager(token_secret, token_ttl_seconds, clock)
        self._max_failed = max_failed_attempts
        self._lockout = lockout_seconds
        self._clock = clock
 
 
    # ---------------------------------------------------------------- password-based
    def register(self, username: str, password: str) -> str:
        username = normalize_username(username)
        if not USERNAME_RULE.fullmatch(username):
            raise InvalidUsername("username must be 3-32 characters: a-z, 0-9, '_', '.' or '-'")
        problems = password_problems(password, username)
        if problems:
            raise WeakPassword("password " + "; ".join(problems))
        record = UserRecord(user_id=new_user_id(), username=username,
                            password_hash=hash_password(password))
        with self._lock:
            if self.store.get(username) is not None:
                raise UserExists("username already taken")
            try:
                self.store.add(record)
            except ValueError:          # added by someone else between the check and add
                raise UserExists("username already taken") from None
        return record.user_id
 
    def _check_password(self, username: str, password: str) -> UserRecord:
        """Verify a password with lockout. Raises InvalidCredentials or AccountLocked."""
        username = normalize_username(username)     # same rule as register
        with self._lock:
            return self._check_password_locked(username, password)
 
    def _check_password_locked(self, username: str, password: str) -> UserRecord:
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
        return self.tokens.issue(user.user_id, method="password",
                                 session_version=user.session_version)
 
    def change_password(self, username: str, old_password: str, new_password: str) -> str:
        """Change the password. Every token issued before the change stops working.

        Returns a new token for the user, so the session that made the change can
        carry on. The user's private signing key is kept by the client, encrypted with
        the password, so the client must re-encrypt it too (KeyManager.change_password).
        """
        with self._lock:
            user = self._check_password(username, old_password)
            problems = password_problems(new_password, user.username)
            if problems:
                raise WeakPassword("password " + "; ".join(problems))
            user = replace(user, password_hash=hash_password(new_password),
                           session_version=user.session_version + 1)
            self.store.update(user)
        return self.tokens.issue(user.user_id, method="password",
                                 session_version=user.session_version)

    # ---------------------------------------------------------------- public keys
    def set_public_key(self, user_id: str, public_key_pem: str) -> bool:
        """Register the user's signing public key (PEM). True if it changed."""
        with self._lock:
            user = self.store.get_by_id(user_id)
            if user is None:
                raise InvalidCredentials("unknown user")
            if user.public_key == public_key_pem:
                return False
            self.store.update(replace(user, public_key=public_key_pem))
            return True

    def public_key_of(self, username: str) -> str | None:
        """The registered public key (PEM) of a user, or None."""
        user = self.store.get(normalize_username(username))
        return user.public_key if user else None
 
    # ---------------------------------------------------------------- sessions
    def verify_token(self, token: str) -> str | None:
        """Return the user id for a valid token, else None. Use on every protected request."""
        payload = self.tokens.decode(token)
        if payload is None:
            return None
        user = self.store.get_by_id(payload["sub"])
        if user is None or payload["ver"] != user.session_version:
            return None
        return payload["sub"]
 
    def token_info(self, token: str) -> dict | None:
        """Full token payload (user id, login method, expiry) or None."""
        return self.tokens.decode(token)
 
    def logout(self, token: str) -> None:
        self.tokens.revoke(token)
 