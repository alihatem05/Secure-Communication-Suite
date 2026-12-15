from collections.abc import AsyncIterator
from fastapi import Request
from sqlalchemy.ext.asyncio import (AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine)
from backend.chat.models import Base
from backend.config import DATABASE_URL

engine = create_async_engine(DATABASE_URL)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)

async def get_db(request: Request):
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with session_factory() as session:
        yield session

async def init_db(target_engine: AsyncEngine = engine):
    async with target_engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
