from contextlib import asynccontextmanager
from typing import AsyncIterator
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from backend.chat.api.controllers.client_controller import router as client_router
from backend.chat.client_tcp import close_all_connections
from backend.chat.crypto.key_manager import create_application_key_manager
from backend.chat.models.base import ClientBase
from backend.chat.net.tls import create_client_context
from backend.config import CLIENT_DATABASE_URL, CLIENT_PAGE_DIR, LOGIN_PAGE_DIR, SERVER_URL, TLS_CA_FILE
from backend.database import init_db, make_engine_and_session

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    engine, session_factory = make_engine_and_session(CLIENT_DATABASE_URL)
    app.state.session_factory = session_factory
    try:
        app.state.key_manager = create_application_key_manager()
        app.state.tls_context = create_client_context(TLS_CA_FILE)
        await init_db(engine, ClientBase.metadata)
        yield
    finally:
        await close_all_connections()
        await engine.dispose()

app = FastAPI(title="Client Chat", lifespan=lifespan)
app.include_router(client_router, prefix="/api", tags=["client"])
app.mount("/static/login", StaticFiles(directory=LOGIN_PAGE_DIR), name="login-static")
app.mount("/static/client", StaticFiles(directory=CLIENT_PAGE_DIR), name="client-static")

@app.get("/", include_in_schema=False)
async def login_page() -> FileResponse:
    return FileResponse(LOGIN_PAGE_DIR / "index.html")

@app.get("/chat", include_in_schema=False)
async def chat_page() -> FileResponse:
    return FileResponse(CLIENT_PAGE_DIR / "index.html")

@app.get("/api/info")
async def get_info() -> dict[str, str]:
    return {"name": "Client", "role": "client", "server_url": SERVER_URL}