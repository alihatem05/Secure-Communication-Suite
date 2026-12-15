import uuid
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from backend.config import ALGORITHM, JWT_EXPIRY_MINUTES, JWT_SECRET


def create_access_token(user_id: uuid.UUID) -> str:
    if not JWT_SECRET:
        raise RuntimeError("Set JWT_SECRET in backend/.env before logging in.")
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRY_MINUTES)
    return jwt.encode(
        {"sub": str(user_id), "exp": expires_at},
        JWT_SECRET,
        algorithm=ALGORITHM,
    )


def decode_access_token(token: str) -> uuid.UUID | None:
    if not JWT_SECRET:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
        return uuid.UUID(payload["sub"])
    except (JWTError, KeyError, TypeError, ValueError):
        return None
