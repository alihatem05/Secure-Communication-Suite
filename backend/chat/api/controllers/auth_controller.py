from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from backend.chat.dependencies.auth import get_current_user
from backend.chat.models.user import User
from backend.chat.schemas.auth import LoginRequest, TokenResponse
from backend.chat.services.auth.auth_service import authenticate_user
from backend.chat.services.auth.jwt import create_access_token
from backend.database import get_db

router = APIRouter()


@router.post("/login", response_model=TokenResponse)
async def login(credentials: LoginRequest, db: AsyncSession = Depends(get_db)) -> TokenResponse:
    user = await authenticate_user(db, credentials.username, credentials.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    return TokenResponse(
        access_token=create_access_token(user.id),
        token_type="bearer",
        username=user.username,
        display_name=user.display_name,
    )


@router.get("/me")
async def get_logged_in_user(user: User = Depends(get_current_user)) -> dict[str, str]:
    return {"username": user.username, "display_name": user.display_name}
