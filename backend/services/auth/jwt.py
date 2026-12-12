import uuid
from datetime import datetime, timedelta, timezone
from jose import JWTError, jwt
from backend.config import JWT_EXPIRY_MINUTES, JWT_SECRET, ALGORITHM

def create_access_token(user_id: uuid.UUID) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRY_MINUTES)
    return jwt.encode({"sub": str(user_id), "exp": expire}, JWT_SECRET, algorithm=ALGORITHM)

def decode_access_token(token: str) -> uuid.UUID | None:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
        return uuid.UUID(payload["sub"])
    except (JWTError, KeyError, ValueError):
        return None
