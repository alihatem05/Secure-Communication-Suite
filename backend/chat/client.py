from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urlsplit
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from backend.chat.api.router import auth_router
from backend.config import (
    CLIENT_PAGE_DIR,
    CLIENT_URL,
    DATABASE_URL,
    LOGIN_PAGE_DIR,
    SERVER_URL,
)
from backend.database import init_db

app_engine = create_async_engine(DATABASE_URL)
session_factory = async_sessionmaker(app_engine, expire_on_commit=False)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await init_db(app_engine)
    try:
        yield
    finally:
        await app_engine.dispose()


app = FastAPI(title="Client Chat", lifespan=lifespan)
app.state.session_factory = session_factory
app.add_middleware(CORSMiddleware, allow_origins=[CLIENT_URL], allow_methods=["*"], allow_headers=["*"])
app.mount(
    "/static/login",
    StaticFiles(directory=str(LOGIN_PAGE_DIR)),
    name="login-static",
)
app.mount(
    "/static/client",
    StaticFiles(directory=str(CLIENT_PAGE_DIR)),
    name="client-static",
)
app.include_router(auth_router)


@app.get("/", include_in_schema=False)
async def home_page() -> FileResponse:
    return FileResponse(LOGIN_PAGE_DIR / "index.html")


@app.get("/chat", include_in_schema=False)
async def chat_page() -> FileResponse:
    return FileResponse(CLIENT_PAGE_DIR / "index.html")


@app.get("/api/info")
async def get_info() -> dict[str, str]:
    return {"name": "Client", "role": "client", "server_url": SERVER_URL}


def main() -> None:
    address = urlsplit(CLIENT_URL)
    if (
        address.scheme not in {"http", "https"}
        or not address.hostname
        or address.path not in {"", "/"}
    ):
        raise ValueError("CLIENT_URL must be an absolute http(s) URL.")
    uvicorn.run(app, host=address.hostname, port=address.port or (443 if address.scheme == "https" else 80))


if __name__ == "__main__":
    main()