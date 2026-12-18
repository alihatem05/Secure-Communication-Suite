import asyncio
from contextlib import asynccontextmanager
from typing import AsyncIterator
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from backend.chat.api.controllers.chat_controller import router as chat_router
from backend.chat.crypto.key_manager import create_application_key_manager
from backend.chat.models.base import Base
from backend.chat.server_tcp import start_tcp_server
from backend.chat.crypto.storage import load_storage_key
from backend.config import (
    CLIENT_URL,
    MESSAGE_STORAGE_KEY,
    SERVER_DATABASE_URL,
    SERVER_PAGE_DIR,
)
from backend.database import init_db, make_engine_and_session, migrate_legacy_messages

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    engine, session_factory = make_engine_and_session(SERVER_DATABASE_URL)
    app.state.session_factory = session_factory
    tcp_server: asyncio.Server | None = None
    try:
        key_manager = create_application_key_manager()
        app.state.key_manager = key_manager
        app.state.rsa_private_key = key_manager.get_or_create_rsa_private_key()
        app.state.message_storage_key = load_storage_key(MESSAGE_STORAGE_KEY)
        await init_db(engine, Base.metadata)
        await migrate_legacy_messages(engine, app.state.message_storage_key)
        tcp_server = await start_tcp_server(app)
        yield
    finally:
        if tcp_server is not None:
            tcp_server.close()
            await tcp_server.wait_closed()
        await engine.dispose()

app = FastAPI(title="Server Chat", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[CLIENT_URL],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(chat_router)
app.mount("/static/server", StaticFiles(directory=SERVER_PAGE_DIR), name="server-static")

@app.get("/", include_in_schema=False)

@app.get("/chat", include_in_schema=False)
async def inbox_page() -> FileResponse:
    return FileResponse(SERVER_PAGE_DIR / "index.html")

@app.get("/api/info")
async def get_info():
    return {"name": "Server", "role": "server", "server_url": ""}
