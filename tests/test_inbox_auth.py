import asyncio
import secrets
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException, Request
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.chat.api.controllers.chat_controller import get_messages, store_message
from backend.chat.crypto.hashing import inbox_request_digest
from backend.chat.crypto.key_manager import KeyManager
from backend.chat.models.base import Base
from backend.chat.schemas.chat import ChatMessage


def test_inbox_requires_service_hmac_and_filters_to_recipient(tmp_path):
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        key_manager = KeyManager(tmp_path)
        hmac_key = key_manager.get_or_create_secret_key("message_hmac")
        storage_key = secrets.token_bytes(32)
        app = FastAPI()
        app.state.key_manager = key_manager
        app.state.message_storage_key = storage_key
        request = Request({"type": "http", "app": app})
        async with session_factory() as session:
            for message_id, sender, recipient in (
                ("alice-message", "alice", "bob"),
                ("carol-message", "carol", "dave"),
            ):
                await store_message(
                    session,
                    ChatMessage(
                        id=message_id,
                        sender=sender,
                        recipient=recipient,
                        timestamp=datetime.now(timezone.utc),
                        nonce="A" * 16,
                        ciphertext="B" * 24,
                        sender_encrypted_key="C" * 512,
                        recipient_encrypted_key="D" * 512,
                    ),
                    storage_key,
                )

            messages = await get_messages(
                request,
                "bob",
                inbox_request_digest("bob", hmac_key),
                session,
            )
            assert [message.id for message in messages] == ["alice-message"]

            with pytest.raises(HTTPException) as error:
                await get_messages(request, "bob", "0" * 64, session)
            assert error.value.status_code == 401

        await engine.dispose()

    asyncio.run(run())
