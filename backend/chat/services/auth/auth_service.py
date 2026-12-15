from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.chat.models.user import User
from backend.chat.services.auth.password import verify_password


async def authenticate_user(
    db: AsyncSession,
    username: str,
    password: str,
) -> User | None:
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None or not verify_password(password, user.password_hash):
        return None
    return user
