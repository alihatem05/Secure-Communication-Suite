from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.models import User
from backend.services.auth.jwt import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)

async def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme), db: AsyncSession = Depends(get_db)):
    user_id = decode_access_token(credentials.credentials) if credentials else None
    print("auth debug | token present:", credentials is not None, "| decoded id:", user_id)
    user = await db.get(User, user_id) if user_id else None
    print("auth debug | user found:", user is not None)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    return user
