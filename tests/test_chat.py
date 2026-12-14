from fastapi.testclient import TestClient

from backend.chat.common import create_app


def test_chat_ui_and_server_identity():
    client = TestClient(create_app("Test"))

    page = client.get("/")
    assert page.status_code == 200
    assert "Simple Chat" in page.text
    assert client.get("/api/info").json() == {"name": "Test"}
    assert client.get("/static/app.js").status_code == 200


def test_messages_are_stored_and_duplicate_posts_are_idempotent():
    client = TestClient(create_app("Test"))
    message = {
        "id": "message-1",
        "sender": "Alice",
        "text": "Hello",
        "timestamp": "2026-12-14T20:00:00Z",
    }

    assert client.post("/api/messages", json=message).json() == message
    assert client.post("/api/messages", json=message).json() == message
    assert client.get("/api/messages").json() == [message]


def test_message_is_available_on_both_servers():
    sender_server = TestClient(create_app("Server"))
    receiver_server = TestClient(create_app("Client"))
    message = {
        "id": "message-between-peers",
        "sender": "Alice",
        "text": "Hello from the server",
        "timestamp": "2026-12-14T20:00:00Z",
    }

    assert receiver_server.post("/api/messages", json=message).status_code == 200
    assert sender_server.post("/api/messages", json=message).status_code == 200
    assert sender_server.get("/api/messages").json() == [message]
    assert receiver_server.get("/api/messages").json() == [message]


def test_message_validation_and_cross_origin_requests():
    client = TestClient(create_app("Test"))

    assert client.post(
        "/api/messages",
        json={
            "id": "message-2",
            "sender": "Alice",
            "text": "",
            "timestamp": "2026-12-14T20:00:00Z",
        },
    ).status_code == 422

    preflight = client.options(
        "/api/messages",
        headers={
            "Origin": "http://127.0.0.1:8001",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == "*"
