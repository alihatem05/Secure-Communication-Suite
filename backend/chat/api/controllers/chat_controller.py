from datetime import timezone
from fastapi import APIRouter, Depends, Header, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.encoders import jsonable_encoder
from sqlalchemy import or_, select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession
from backend.chat.crypto.hashing import verify_inbox_request
from backend.chat.crypto.rsa import serialize_public_key
from backend.chat.crypto.storage import decrypt_at_rest, encrypt_at_rest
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


def serialize_message(record: ChatMessageRecord, storage_key: bytes) -> ChatMessage:
    timestamp = record.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    payload = decrypt_at_rest(record.encrypted_payload, storage_key)
    return ChatMessage.model_validate(
        {
            "id": record.id,
            "sender": record.sender,
            "recipient": record.recipient,
            "timestamp": timestamp,
            **payload,
        }
    )


async def store_message(
    db: AsyncSession,
    message: ChatMessage,
    storage_key: bytes,
) -> ChatMessage:
    timestamp = message.timestamp
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(timezone.utc).replace(tzinfo=None)

    encrypted_payload = encrypt_at_rest(
        {
            "nonce": message.nonce,
            "ciphertext": message.ciphertext,
            "sender_encrypted_key": message.sender_encrypted_key,
            "recipient_encrypted_key": message.recipient_encrypted_key,
        },
        storage_key,
    )
    statement = insert(ChatMessageRecord).values(
        id=message.id,
        sender=message.sender,
        recipient=message.recipient,
        encrypted_payload=encrypted_payload,
        timestamp=timestamp,
    )
    await db.execute(statement.on_conflict_do_nothing(index_elements=["id"]))
    await db.commit()

    result = await db.execute(
        select(ChatMessageRecord).where(ChatMessageRecord.id == message.id)
    )
    return serialize_message(result.scalar_one(), storage_key)


async def broadcast_message(message: ChatMessage):
    event = {"type": "new_message", "message": jsonable_encoder(message)}
    for connection in tuple(inbox_connections):
        try:
            await connection.send_json(event)
        except (RuntimeError, WebSocketDisconnect):
            inbox_connections.discard(connection)


@router.get("/api/messages", response_model=list[ChatMessage])
async def get_messages(
    request: Request,
    username: str,
    service_auth: str = Header(alias="X-Service-Auth"),
    db: AsyncSession = Depends(get_db),
) -> list[ChatMessage]:
    hmac_key = request.app.state.key_manager.get_or_create_secret_key("message_hmac")
    if not verify_inbox_request(username, service_auth, hmac_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Service authentication failed.",
        )
    result = await db.execute(
        select(ChatMessageRecord)
        .where(
            ChatMessageRecord.recipient != "",
            or_(
                ChatMessageRecord.sender == username,
                ChatMessageRecord.recipient == username,
            )
        )
        .order_by(ChatMessageRecord.timestamp, ChatMessageRecord.id)
    )
    storage_key = request.app.state.message_storage_key
    return [
        serialize_message(record, storage_key) for record in result.scalars()
    ]


@router.websocket("/ws/inbox")
async def inbox_websocket(websocket: WebSocket):
    await websocket.accept()
    inbox_connections.add(websocket)
    try:
        session_factory = websocket.app.state.session_factory
        async with session_factory() as db:
            result = await db.execute(
                select(ChatMessageRecord)
                .where(ChatMessageRecord.recipient != "")
                .order_by(ChatMessageRecord.timestamp, ChatMessageRecord.id)
            )
            messages = [
                serialize_message(
                    record,
                    websocket.app.state.message_storage_key,
                )
                for record in result.scalars()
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