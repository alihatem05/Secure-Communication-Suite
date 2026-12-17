import asyncio
from sqlalchemy import select
from backend.chat.crypto.auth.password import hash_password
from backend.chat.crypto.auth.policy import password_problems
from backend.chat.models.base import ClientBase
from backend.chat.models.user import User
from backend.config import CLIENT_DATABASE_URL
from backend.database import init_db, make_engine_and_session

SEED_USERS = (
    ("ali_hatem05", "Ali Hatem", "13030555a"),
    ("wael", "Youssef Wael", "12345"),
)

async def seed_users():
    engine, session_factory = make_engine_and_session(CLIENT_DATABASE_URL)
    try:
        await init_db(engine, ClientBase.metadata)
        async with session_factory() as session:
            for username, name, password in SEED_USERS:
                problems = password_problems(password, username)
                if problems:
                    raise ValueError(
                        f"Invalid seed password for {username}: {', '.join(problems)}"
                    )
                result = await session.execute(
                    select(User).where(User.username == username)
                )
                if result.scalar_one_or_none() is None:
                    session.add(
                        User(
                            username=username,
                            display_name=name,
                            password_hash=hash_password(password),
                        )
                    )
            await session.commit()
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(seed_users())
