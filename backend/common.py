from collections import deque
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
MAX_MESSAGES = 500


class ChatMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    text: str = Field(min_length=1, max_length=2000)
    timestamp: datetime


def create_app(name: str) -> FastAPI:
    messages: deque[ChatMessage] = deque(maxlen=MAX_MESSAGES)
    app = FastAPI(title=f"{name} Chat")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(FRONTEND_DIR / "index.html")

    @app.get("/api/info")
    async def get_info() -> dict[str, str]:
        return {"name": name}

    @app.get("/api/messages", response_model=list[ChatMessage])
    async def get_messages() -> list[ChatMessage]:
        return list(messages)

    @app.post("/api/messages", response_model=ChatMessage)
    async def receive_message(message: ChatMessage) -> ChatMessage:
        for existing in messages:
            if existing.id == message.id:
                return existing
        messages.append(message)
        return message

    return app
