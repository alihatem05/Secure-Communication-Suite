import asyncio
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from fastapi import FastAPI, HTTPException, Request
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.chat.api.controllers.client_controller import send_message
from backend.chat.client_tcp import server_connections
from backend.chat.crypto.envelope import decrypt_message
from backend.chat.crypto.hashing import verify_envelope_digest
from backend.chat.crypto.key_manager import KeyManager
from backend.chat.crypto.rsa import generate_private_key, serialize_public_key
from backend.chat.models.base import ClientBase
from backend.chat.models.user import User
from backend.chat.schemas.chat import MessageSubmission


def test_client_api_encrypts_direct_envelope_for_server_transport(tmp_path):
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(ClientBase.metadata.create_all)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        alice_public_key = serialize_public_key(
            generate_private_key().public_key()
        ).decode("ascii")
        bob_public_key = serialize_public_key(
            generate_private_key().public_key()
        ).decode("ascii")
        async with session_factory() as session:
            session.add_all(
                [
                    User(
                        username="alice",
                        display_name="Alice",
                        password_hash="test-hash",
                        public_key=alice_public_key,
                    ),
                    User(
                        username="bob",
                        display_name="Bob",
                        password_hash="test-hash",
                        public_key=bob_public_key,
                    ),
                ]
            )
            await session.commit()

        key_manager = KeyManager(tmp_path)
        hmac_key = key_manager.get_or_create_secret_key("message_hmac")
        transport_private_key = generate_private_key()
        received = {}

        class FakeConnection:
            public_key = transport_private_key.public_key()

            async def request(self, payload):
                received.update(payload)
                assert verify_envelope_digest(payload, hmac_key)
                received["inner"] = json.loads(
                    decrypt_message(payload, transport_private_key)
                )
                return {"type": "ack", "id": payload["id"]}

            async def close(self):
                return None

        connection = FakeConnection()
        server_connections["alice"] = connection
        app = FastAPI()
        app.state.key_manager = key_manager
        request = Request({"type": "http", "app": app})
        message = MessageSubmission(
            id="direct-message-1",
            sender="alice",
            recipient="bob",
            timestamp=datetime.now(timezone.utc),
            nonce="A" * 16,
            ciphertext="B" * 24,
            sender_encrypted_key="C" * 512,
            recipient_encrypted_key="D" * 512,
        )
        try:
            async with session_factory() as session:
                response = await send_message(message, request, session, "alice")
                assert response == {
                    "id": "direct-message-1",
                    "status": "sent",
                }
                assert received["inner"]["sender"] == "alice"
                assert received["inner"]["recipient"] == "bob"
                assert "text" not in received["inner"]

                with pytest.raises(HTTPException) as error:
                    forged = message.model_copy(update={"sender": "mallory"})
                    await send_message(forged, request, session, "alice")
                assert error.value.status_code == 422
        finally:
            server_connections.pop("alice", None)
            await engine.dispose()

    asyncio.run(run())
