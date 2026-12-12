from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from backend.config import settings
from backend.models.base import Base
import backend.models

engine = create_async_engine(settings.DATABASE_URL)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_db():
    async with SessionLocal() as session:
        yield session


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)