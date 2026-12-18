import asyncio
import base64
import secrets
from datetime import datetime

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy import inspect, text

from backend.chat.crypto.storage import (
    StorageEncryptionError,
    decrypt_at_rest,
    encrypt_at_rest,
    load_storage_key,
)
from backend.chat.models.base import Base
from backend.chat.models.message import ChatMessageRecord
from backend.chat.schemas.chat import ChatMessage
from backend.chat.api.controllers.chat_controller import serialize_message, store_message
from backend.database import migrate_legacy_messages, remove_user_public_key_column


def test_storage_key_requires_base64_encoded_32_bytes():
    key = secrets.token_bytes(32)

    assert load_storage_key(base64.b64encode(key).decode("ascii")) == key
    with pytest.raises(StorageEncryptionError):
        load_storage_key(None)
    with pytest.raises(StorageEncryptionError):
        load_storage_key(base64.b64encode(b"short").decode("ascii"))


def test_at_rest_encryption_hides_and_authenticates_payload():
    key = secrets.token_bytes(32)
    payload = {"ciphertext": "confidential content"}

    encrypted = encrypt_at_rest(payload, key)
    encrypted_bytes = bytearray(base64.b64decode(encrypted[3:]))
    encrypted_bytes[-1] ^= 1
    modified = "v1:" + base64.b64encode(encrypted_bytes).decode("ascii")

    assert "confidential content" not in encrypted
    assert decrypt_at_rest(encrypted, key) == payload
    with pytest.raises(StorageEncryptionError):
        decrypt_at_rest(modified, key)


def test_message_database_encrypts_text_at_rest():
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        key = secrets.token_bytes(32)
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async_session = async_sessionmaker(engine, expire_on_commit=False)

        message = ChatMessage(
            id="message-storage-test",
            sender="alice",
            timestamp="2026-12-17T20:45:00+00:00",
            text="confidential message",
        )
        async with async_session() as session:
            saved = await store_message(session, message, key)
            record = await session.get(ChatMessageRecord, message.id)
            assert record is not None
            assert message.text not in record.encrypted_payload
            assert serialize_message(record, key) == saved

        await engine.dispose()

    asyncio.run(run())


def test_legacy_plaintext_column_is_encrypted_and_removed():
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        key = secrets.token_bytes(32)
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "CREATE TABLE chat_messages ("
                    "id VARCHAR(100) PRIMARY KEY, "
                    "sender VARCHAR(40) NOT NULL, "
                    "recipient VARCHAR(40) NOT NULL DEFAULT '', "
                    "text TEXT NOT NULL, "
                    "timestamp DATETIME NOT NULL)"
                )
            )
            await connection.execute(
                text(
                    "INSERT INTO chat_messages (id, sender, text, timestamp) "
                    "VALUES ('old-1', 'alice', 'legacy secret', '2026-12-17')"
                )
            )

        await migrate_legacy_messages(engine, key)
        async with engine.connect() as connection:
            columns = await connection.run_sync(
                lambda sync_connection: {
                    column["name"]
                    for column in inspect(sync_connection).get_columns(
                        "chat_messages"
                    )
                }
            )
            row = (
                await connection.execute(
                    text(
                        "SELECT encrypted_payload "
                        "FROM chat_messages WHERE id = 'old-1'"
                    )
                )
            ).one()

        assert "text" not in columns
        assert "recipient" not in columns
        assert "legacy secret" not in row.encrypted_payload
        assert decrypt_at_rest(row.encrypted_payload, key) == {
            "text": "legacy secret"
        }
        await engine.dispose()

    asyncio.run(run())


def test_existing_encrypted_direct_messages_are_removed_from_recipient_schema():
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        key = secrets.token_bytes(32)
        old_payload = encrypt_at_rest(
            {
                "nonce": "A" * 16,
                "ciphertext": "B" * 24,
                "sender_encrypted_key": "C" * 512,
                "recipient_encrypted_key": "D" * 512,
            },
            key,
        )
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "CREATE TABLE chat_messages ("
                    "id VARCHAR(100) PRIMARY KEY, "
                    "sender VARCHAR(40) NOT NULL, "
                    "recipient VARCHAR(40) NOT NULL, "
                    "encrypted_payload TEXT NOT NULL, "
                    "timestamp DATETIME NOT NULL)"
                )
            )
            await connection.execute(
                text(
                    "INSERT INTO chat_messages "
                    "(id, sender, recipient, encrypted_payload, timestamp) "
                    "VALUES ('old-e2e', 'alice', 'bob', :payload, '2026-12-17')"
                ),
                {"payload": old_payload},
            )

        await migrate_legacy_messages(engine, key)
        async with engine.connect() as connection:
            columns = await connection.run_sync(
                lambda sync_connection: {
                    column["name"]
                    for column in inspect(sync_connection).get_columns(
                        "chat_messages"
                    )
                }
            )

        assert "recipient" not in columns
        assert serialize_message(
            ChatMessageRecord(
                id="old-e2e",
                sender="alice",
                timestamp=datetime(2026, 12, 17),
                encrypted_payload=old_payload,
            ),
            key,
        ) is None
        await engine.dispose()

    asyncio.run(run())


def test_previous_legacy_text_payload_remains_readable():
    key = secrets.token_bytes(32)
    record = ChatMessageRecord(
        id="legacy-payload",
        sender="alice",
        timestamp=datetime(2026, 12, 17),
        encrypted_payload=encrypt_at_rest({"legacy_text": "old message"}, key),
    )

    assert serialize_message(record, key).text == "old message"


def test_obsolete_user_public_key_column_is_removed():
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.execute(
                text(
                    "CREATE TABLE users ("
                    "id INTEGER PRIMARY KEY, "
                    "username TEXT NOT NULL, "
                    "public_key TEXT)"
                )
            )
        await remove_user_public_key_column(engine)
        async with engine.connect() as connection:
            columns = await connection.run_sync(
                lambda sync_connection: {
                    column["name"]
                    for column in inspect(sync_connection).get_columns("users")
                }
            )
        assert "public_key" not in columns
        await engine.dispose()

    asyncio.run(run())
