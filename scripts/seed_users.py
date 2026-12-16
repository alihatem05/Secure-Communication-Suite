import asyncio

from sqlalchemy import select

from backend.chat.models.base import ClientBase
from backend.chat.models.user import User
from backend.chat.services.auth.password import hash_password
from backend.config import CLIENT_DATABASE_URL
from backend.database import init_db, make_engine_and_session

SEED_USERS = (
    ("alice", "alice-password"),
    ("bob", "bob-password"),
)


async def seed_users() -> None:
    """Create local demo accounts in the client database."""
    engine, session_factory = make_engine_and_session(CLIENT_DATABASE_URL)
    try:
        await init_db(engine, ClientBase.metadata)
        async with session_factory() as session:
            for username, password in SEED_USERS:
                result = await session.execute(
                    select(User).where(User.username == username)
                )
                if result.scalar_one_or_none() is None:
                    session.add(
                        User(
                            username=username,
                            display_name=username.title(),
                            password_hash=hash_password(password),
                        )
                    )
            await session.commit()
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(seed_users())
