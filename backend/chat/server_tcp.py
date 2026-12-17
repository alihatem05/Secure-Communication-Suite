import asyncio
from asyncio import StreamReader, StreamWriter
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from backend.chat.api.controllers.chat_controller import broadcast_message, store_message
from backend.chat.crypto.envelope import EnvelopeError, decrypt_message
from backend.chat.crypto.hashing import verify_envelope_digest
from backend.chat.net.framing import recv_json, send_json
from backend.chat.schemas.chat import ChatMessage, EncryptedMessage, IncomingMessage
from backend.config import SERVER_TCP_HOST, SERVER_TCP_PORT

async def handle_client(reader: StreamReader, writer: StreamWriter, app: FastAPI) -> None:
    try:
        while True:
            event = await recv_json(reader)
            kind = event.get("type") if isinstance(event, dict) else None

            if kind == "logout":
                return
            if kind != "message":
                await send_json(
                    writer,
                    {
                        "type": "error",
                        "code": "invalid_event",
                        "detail": "Expected a message event.",
                    },
                )
                continue

            if not verify_envelope_digest(
                event,
                app.state.key_manager.get_or_create_secret_key("message_hmac"),
            ):
                await send_json(
                    writer,
                    {
                        "type": "error",
                        "code": "integrity_failed",
                        "detail": "Message integrity check failed.",
                    },
                )
                continue

            try:
                encrypted = EncryptedMessage.model_validate(event)
            except ValidationError:
                await send_json(
                    writer,
                    {
                        "type": "error",
                        "code": "invalid_message",
                        "detail": "Message payload is invalid.",
                    },
                )
                continue

            try:
                text = decrypt_message(event, app.state.rsa_private_key)
                incoming = IncomingMessage(
                    id=encrypted.id,
                    sender=encrypted.sender,
                    text=text,
                    timestamp=encrypted.timestamp,
                )
            except (EnvelopeError, ValidationError):
                await send_json(
                    writer,
                    {
                        "type": "error",
                        "code": "integrity_failed",
                        "detail": "Message authentication failed.",
                    },
                )
                continue

            message = ChatMessage(**incoming.model_dump())
            try:
                async with app.state.session_factory() as session:
                    stored_message = await store_message(session, message)
            except IntegrityError:
                await send_json(writer, {"type": "ack", "id": message.id})
                continue
            except SQLAlchemyError:
                await send_json(
                    writer,
                    {
                        "type": "error",
                        "code": "storage_failed",
                        "detail": "The server could not store the message.",
                    },
                )
                continue

            await broadcast_message(stored_message)
            await send_json(writer, {"type": "ack", "id": stored_message.id})
    except (ConnectionError, TimeoutError, ValueError):
        return
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def start_tcp_server(app: FastAPI) -> asyncio.Server:
    async def client_connected(reader: StreamReader, writer: StreamWriter):
        await handle_client(reader, writer, app)

    return await asyncio.start_server(client_connected, SERVER_TCP_HOST, SERVER_TCP_PORT)