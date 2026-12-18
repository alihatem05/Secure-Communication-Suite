import asyncio
import json
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
import pytest

from backend.chat.api.controllers.client_controller import send_message
from backend.chat.client_tcp import server_connections
from backend.chat.crypto.envelope import decrypt_message
from backend.chat.crypto.hashing import verify_envelope_digest
from backend.chat.crypto.key_manager import KeyManager
from backend.chat.crypto.rsa import generate_private_key
from backend.chat.schemas.chat import MessageSubmission


def test_client_api_sends_authenticated_message_to_server(tmp_path):
    async def run():
        key_manager = KeyManager(tmp_path)
        hmac_key = key_manager.get_or_create_secret_key("message_hmac")
        received = {}
        transport_private_key = generate_private_key()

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
            id="server-message-1",
            sender="alice",
            timestamp=datetime.now(timezone.utc),
            text="Hello server",
        )
        try:
            response = await send_message(message, request, "alice")
            assert response == {"id": "server-message-1", "status": "sent"}
            assert received["inner"] == message.model_dump(mode="json")

            with pytest.raises(HTTPException) as error:
                forged = message.model_copy(update={"sender": "mallory"})
                await send_message(forged, request, "alice")
            assert error.value.status_code == 422
        finally:
            server_connections.pop("alice", None)

    asyncio.run(run())
