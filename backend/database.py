from collections.abc import AsyncIterator
from fastapi import Request
from sqlalchemy import MetaData, inspect, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from backend.chat.crypto.storage import encrypt_at_rest


def make_engine_and_session(url: str) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(url)
    return engine, async_sessionmaker(engine, expire_on_commit=False)


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with session_factory() as session:
        yield session


async def init_db(engine: AsyncEngine, metadata: MetaData) -> None:
    async with engine.begin() as connection:
        await connection.run_sync(metadata.create_all)


async def remove_user_public_key_column(engine: AsyncEngine) -> None:
    async with engine.begin() as connection:
        columns = await connection.run_sync(
            lambda sync_connection: {
                column["name"]
                for column in inspect(sync_connection).get_columns("users")
            }
        )
        if "public_key" in columns:
            await connection.exec_driver_sql(
                "ALTER TABLE users DROP COLUMN public_key"
            )


async def migrate_legacy_messages(engine: AsyncEngine, storage_key: bytes) -> None:
    if engine.dialect.name not in {"sqlite", "postgresql"}:
        raise RuntimeError(
            f"Message schema migration is unsupported for {engine.dialect.name}."
        )

    async with engine.begin() as connection:
        columns = await connection.run_sync(
            lambda sync_connection: {
                column["name"]
                for column in inspect(sync_connection).get_columns("chat_messages")
            }
        )
        if "encrypted_payload" not in columns:
            if "text" not in columns:
                raise RuntimeError("The chat_messages table has an unsupported schema.")
            await connection.exec_driver_sql(
                "ALTER TABLE chat_messages ADD COLUMN encrypted_payload TEXT"
            )
            columns.add("encrypted_payload")

        if "text" in columns:
            rows = await connection.execute(
                text(
                    "SELECT id, text FROM chat_messages "
                    "WHERE encrypted_payload IS NULL"
                )
            )
            for message_id, plaintext in rows:
                payload = encrypt_at_rest({"text": plaintext}, storage_key)
                await connection.execute(
                    text(
                        "UPDATE chat_messages SET encrypted_payload = :payload "
                        "WHERE id = :message_id"
                    ),
                    {"payload": payload, "message_id": message_id},
                )

            await connection.exec_driver_sql(
                "ALTER TABLE chat_messages DROP COLUMN text"
            )
            columns.remove("text")

        if "recipient" in columns:
            await connection.exec_driver_sql(
                "ALTER TABLE chat_messages DROP COLUMN recipient"
            )
