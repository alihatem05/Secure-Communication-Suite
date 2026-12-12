from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.api.router import api_router
from backend.config import settings
from backend.database import SessionLocal, init_db
from backend.seed import seed_if_empty

@asynccontextmanager
async def lifespan(app):
    await init_db()
    async with SessionLocal() as db:
        await seed_if_empty(db)
    yield


app = FastAPI(title="Secure Communication Suite", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.FRONTEND_URL],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api")
