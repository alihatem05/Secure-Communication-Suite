from datetime import timezone
from fastapi import APIRouter, Depends, Request, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession
from backend.chat.crypto.rsa import serialize_public_key
from backend.chat.models.message import ChatMessageRecord
from backend.chat.schemas.chat import ChatMessage
from backend.database import get_db

router = APIRouter()
inbox_connections: set[WebSocket] = set()


@router.get("/api/crypto/public-key")
async def get_crypto_public_key(request: Request) -> dict[str, str]:
    public_key = serialize_public_key(request.app.state.rsa_private_key.public_key())
    return {
        "algorithm": "RSA-OAEP-SHA256",
        "public_key": public_key.decode("ascii"),
    }


def serialize_message(record: ChatMessageRecord) -> ChatMessage:
    timestamp = record.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return ChatMessage(
        id=record.id,
        sender=record.sender,
        text=record.text,
        timestamp=timestamp,
    )

async def store_message(db: AsyncSession, message: ChatMessage) -> ChatMessage:
    timestamp = message.timestamp
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)

    statement = insert(ChatMessageRecord).values(
        id=message.id,
        sender=message.sender,
        text=message.text,
        timestamp=timestamp,
    )
    await db.execute(statement.on_conflict_do_nothing(index_elements=["id"]))
    await db.commit()

    result = await db.execute(
        select(ChatMessageRecord).where(ChatMessageRecord.id == message.id)
    )
    return serialize_message(result.scalar_one())


async def broadcast_message(message: ChatMessage):
    event = {"type": "new_message", "message": jsonable_encoder(message)}
    for connection in tuple(inbox_connections):
        try:
            await connection.send_json(event)
        except (RuntimeError, WebSocketDisconnect):
            inbox_connections.discard(connection)


@router.get("/api/messages", response_model=list[ChatMessage])
async def get_messages(db: AsyncSession = Depends(get_db)) -> list[ChatMessage]:
    result = await db.execute(
        select(ChatMessageRecord).order_by(
            ChatMessageRecord.timestamp,
            ChatMessageRecord.id,
        )
    )
    return [serialize_message(record) for record in result.scalars()]


@router.websocket("/ws/inbox")
async def inbox_websocket(websocket: WebSocket):
    await websocket.accept()
    inbox_connections.add(websocket)
    try:
        session_factory = websocket.app.state.session_factory
        async with session_factory() as db:
            result = await db.execute(
                select(ChatMessageRecord).order_by(
                    ChatMessageRecord.timestamp,
                    ChatMessageRecord.id,
                )
            )
            messages = [
                serialize_message(record) for record in result.scalars()
            ]

        await websocket.send_json(
            {
                "type": "history",
                "messages": jsonable_encoder(messages),
            }
        )
        while True:
            event = await websocket.receive()
            if event["type"] == "websocket.disconnect":
                break
    except WebSocketDisconnect:
        pass
    finally:
        inbox_connections.discard(websocket)