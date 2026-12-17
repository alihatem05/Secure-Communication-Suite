from datetime import datetime, timedelta, timezone
from jose import JWTError, jwt
from backend.config import ALGORITHM, JWT_EXPIRY_MINUTES


def create_access_token(username: str, signing_key: bytes) -> str:
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRY_MINUTES)
    return jwt.encode(
        {"sub": username, "exp": expires_at},
        signing_key,
        algorithm=ALGORITHM,
    )


def decode_access_token(token: str, signing_key: bytes) -> str | None:
    try:
        payload = jwt.decode(token, signing_key, algorithms=[ALGORITHM])
        username = payload["sub"]
        return username if isinstance(username, str) and username else None
    except (JWTError, KeyError, TypeError):
        return None