import asyncio

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.chat.api.controllers.client_controller import router
from backend.chat.crypto.auth.jwt import create_access_token
from backend.chat.crypto.key_manager import KeyManager
from backend.chat.crypto.rsa import generate_private_key, serialize_public_key
from backend.chat.models.base import ClientBase
from backend.chat.models.user import User
from backend.database import get_db


def test_authenticated_users_can_register_and_discover_public_keys(tmp_path):
    async def run():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(ClientBase.metadata.create_all)
        session_factory = async_sessionmaker(engine, expire_on_commit=False)
        async with session_factory() as session:
            session.add(
                User(
                    username="alice",
                    display_name="Alice",
                    password_hash="test-hash",
                )
            )
            await session.commit()

        app = FastAPI()
        app.include_router(router, prefix="/api")
        key_manager = KeyManager(tmp_path)
        signing_key = key_manager.get_or_create_secret_key("jwt_signing")
        app.state.key_manager = key_manager
        app.state.session_factory = session_factory

        async def override_get_db():
            async with session_factory() as session:
                yield session

        app.dependency_overrides[get_db] = override_get_db
        token = create_access_token("alice", signing_key)
        headers = {"Authorization": f"Bearer {token}"}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://client.test",
        ) as client:
            first_public_key = serialize_public_key(
                generate_private_key().public_key()
            ).decode("ascii")
            first = await client.put(
                "/api/keys/me",
                json={"public_key": first_public_key},
                headers=headers,
            )
            assert first.status_code == 200
            assert first.json()["changed"] is False

            registered = await client.get("/api/keys", headers=headers)
            assert registered.status_code == 200
            assert registered.json() == [
                {"username": "alice", "public_key": first_public_key}
            ]

            second_public_key = serialize_public_key(
                generate_private_key().public_key()
            ).decode("ascii")
            replaced = await client.put(
                "/api/keys/me",
                json={"public_key": second_public_key},
                headers=headers,
            )
            assert replaced.status_code == 200
            assert replaced.json()["changed"] is True

            invalid = await client.put(
                "/api/keys/me",
                json={"public_key": "not a public key"},
                headers=headers,
            )
            assert invalid.status_code == 422

        await engine.dispose()

    asyncio.run(run())
