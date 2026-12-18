import asyncio
import json
import secrets
from types import SimpleNamespace

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.chat.crypto.envelope import encrypt_message
from backend.chat.crypto.hashing import envelope_digest
from backend.chat.crypto.rsa import generate_private_key
from backend.chat.crypto.storage import decrypt_at_rest
from backend.chat.models.base import Base
from backend.chat.models.message import ChatMessageRecord
from backend.chat.net.framing import recv_json, send_json
from backend.chat.server_tcp import handle_client
from backend.chat.crypto.key_manager import KeyManager


def test_server_accepts_encrypted_direct_message_and_rejects_bad_hmac(tmp_path):
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        key_manager = KeyManager(tmp_path)
        private_key = generate_private_key()
        storage_key = secrets.token_bytes(32)
        app = SimpleNamespace(
            state=SimpleNamespace(
                session_factory=session_factory,
                key_manager=key_manager,
                rsa_private_key=private_key,
                message_storage_key=storage_key,
            )
        )
        tcp_server = await asyncio.start_server(
            lambda reader, writer: handle_client(reader, writer, app),
            "127.0.0.1",
            0,
        )
        port = tcp_server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        timestamp = "2026-12-17T20:45:00+00:00"
        message = {
            "id": "pipeline-message",
            "sender": "alice",
            "recipient": "bob",
            "timestamp": timestamp,
            "nonce": "A" * 16,
            "ciphertext": "B" * 24,
            "sender_encrypted_key": "C" * 512,
            "recipient_encrypted_key": "D" * 512,
        }
        metadata = {
            "type": "message",
            "id": message["id"],
            "sender": message["sender"],
            "timestamp": timestamp,
        }
        payload = {
            **metadata,
            **encrypt_message(
                json.dumps(message, separators=(",", ":")),
                metadata,
                private_key.public_key(),
            ),
        }
        payload["digest"] = envelope_digest(
            payload,
            key_manager.get_or_create_secret_key("message_hmac"),
        )
        await send_json(writer, payload)
        assert await recv_json(reader) == {
            "type": "ack",
            "id": "pipeline-message",
        }

        invalid_payload = {**payload, "id": "rejected-message", "digest": "0" * 64}
        await send_json(writer, invalid_payload)
        error = await recv_json(reader)
        assert error["type"] == "error"
        assert error["code"] == "integrity_failed"

        async with session_factory() as session:
            record = await session.get(ChatMessageRecord, "pipeline-message")
            rejected = await session.get(ChatMessageRecord, "rejected-message")
        assert record is not None
        assert record.recipient == "bob"
        assert "B" * 24 not in record.encrypted_payload
        assert decrypt_at_rest(record.encrypted_payload, storage_key) == {
            "nonce": "A" * 16,
            "ciphertext": "B" * 24,
            "sender_encrypted_key": "C" * 512,
            "recipient_encrypted_key": "D" * 512,
        }
        assert rejected is None

        writer.close()
        await writer.wait_closed()
        tcp_server.close()
        await tcp_server.wait_closed()
        await engine.dispose()

    asyncio.run(run())
