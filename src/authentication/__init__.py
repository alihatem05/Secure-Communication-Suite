"""Authentication Module of the Secure Communication Suite (CSE461).

    password_utils.py  PBKDF2 password hashing and the password-strength policy
    user_store.py      user records and storage (data/users.json by default)
    auth_service.py    AuthService: password login with lockout, change password,
                       signed session tokens

Import everything from the package:

    from authentication import AuthService
"""
from .auth_service import (
    LOCKOUT_SECONDS,
    MAX_FAILED_ATTEMPTS,
    AccountLocked,
    AuthError,
    AuthService,
    InvalidCredentials,
    TokenManager,
    UserExists,
    WeakPassword,
)
from .password_utils import hash_password, password_problems, verify_password
from .user_store import (
    DEFAULT_USERS_FILE,
    JsonUserStore,
    UserRecord,
)

__all__ = [
    "AccountLocked", "AuthError", "AuthService", "DEFAULT_USERS_FILE", "InvalidCredentials",
    "JsonUserStore", "LOCKOUT_SECONDS", "MAX_FAILED_ATTEMPTS", "TokenManager", "UserExists",
    "UserRecord", "WeakPassword",
    "hash_password", "password_problems", "verify_password",
]
