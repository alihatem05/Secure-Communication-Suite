import bcrypt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.chat.crypto.auth.password import hash_password, verify_password
from backend.chat.models.user import User


async def authenticate_user(db: AsyncSession, username: str, password: str) -> User | None:
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None:
        return None
    if verify_password(password, user.password_hash):
        return user

    try:
        legacy_hash_matches = bcrypt.checkpw(
            password.encode("utf-8"),
            user.password_hash.encode("ascii"),
        )
    except (ValueError, TypeError, AttributeError, UnicodeError):
        return None
    if not legacy_hash_matches:
        return None

    user.password_hash = hash_password(password)
    await db.commit()
    return user
