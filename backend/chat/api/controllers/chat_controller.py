from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession
from backend.chat.dependencies.auth import get_current_user
from backend.chat.models.message import ChatMessageRecord
from backend.chat.models.user import User
from backend.chat.schemas.chat import ChatMessage, IncomingMessage
from backend.database import get_db

router = APIRouter()

def serialize_message(record: ChatMessageRecord) -> ChatMessage:
    timestamp = record.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return ChatMessage(id=record.id, sender=record.sender, text=record.text, timestamp=timestamp)


async def store_message(db: AsyncSession, message: ChatMessage) -> ChatMessage:
    timestamp = message.timestamp
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)

    statement = insert(ChatMessageRecord).values(id=message.id, sender=message.sender, text=message.text, timestamp=timestamp)
    await db.execute(statement.on_conflict_do_nothing(index_elements=["id"]))
    await db.commit()

    result = await db.execute(select(ChatMessageRecord).where(ChatMessageRecord.id == message.id))
    record = result.scalar_one()
    return serialize_message(record)


@router.get("/messages", response_model=list[ChatMessage])
async def get_messages(
    db: AsyncSession = Depends(get_db),
) -> list[ChatMessage]:
    result = await db.execute(
        select(ChatMessageRecord).order_by(
            ChatMessageRecord.timestamp,
            ChatMessageRecord.id,
        )
    )
    return [serialize_message(record) for record in result.scalars()]


@router.post("/incoming", response_model=ChatMessage)
async def receive_message(
    message: IncomingMessage,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> ChatMessage:
    return await store_message(
        db,
        ChatMessage(
            id=message.id,
            sender=user.username,
            text=message.text,
            timestamp=message.timestamp,
        ),
    )
