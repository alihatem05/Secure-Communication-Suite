from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from backend.api.router import api_router
from backend.config import FRONTEND_URL
from backend.database import init_db

@asynccontextmanager
async def lifespan(app):
    await init_db()
    yield

app = FastAPI(title="Secure Communication Suite", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_URL],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api")
