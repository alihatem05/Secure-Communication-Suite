import asyncio
import json
from asyncio import StreamReader, StreamWriter
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from backend.chat.api.controllers.chat_controller import broadcast_message, store_message
from backend.chat.crypto.envelope import EnvelopeError, decrypt_message
from backend.chat.crypto.hashing import verify_envelope_digest
from backend.chat.net.framing import recv_json, send_json
from backend.chat.schemas.chat import ChatMessage, EncryptedMessage
from backend.chat.net.tls import create_server_context
from backend.config import SERVER_TCP_HOST, SERVER_TCP_PORT, TLS_CERT_FILE, TLS_KEY_FILE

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
                inner_message = json.loads(
                    decrypt_message(event, app.state.rsa_private_key)
                )
                message = ChatMessage.model_validate(inner_message)
                if (
                    message.id != encrypted.id
                    or message.sender != encrypted.sender
                    or message.timestamp != encrypted.timestamp
                ):
                    raise ValueError("Inner and outer message metadata differ.")
            except (EnvelopeError, ValidationError, ValueError, TypeError):
                await send_json(
                    writer,
                    {
                        "type": "error",
                        "code": "integrity_failed",
                        "detail": "Message authentication failed.",
                    },
                )
                continue

            try:
                async with app.state.session_factory() as session:
                    stored_message = await store_message(
                        session,
                        message,
                        app.state.message_storage_key,
                    )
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

    return await asyncio.start_server(
        client_connected,
        SERVER_TCP_HOST,
        SERVER_TCP_PORT,
        ssl=create_server_context(TLS_CERT_FILE, TLS_KEY_FILE),
        ssl_handshake_timeout=10.0,
    )
