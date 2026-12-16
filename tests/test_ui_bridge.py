"""Tests for the web UI bridge (src/ui/bridge.py): a real ChatServer on localhost,
real ChatBridges, and the bridge's HTTP layer driven with http.client."""
import http.client
import json
import queue
import socket
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authentication import AuthService, JsonUserStore, password_utils  # noqa: E402
from crypto import public_key  # noqa: E402
from keys.key_manager import KeyManagerError  # noqa: E402
from net.client import sign_message  # noqa: E402
from net.server import ChatServer  # noqa: E402
from storage.message_store import MessageStore  # noqa: E402
from ui.bridge import BridgeError, BridgeServer, ChatBridge, describe_frame  # noqa: E402

ALICE_PW = "purple tiger river 42"
BOB_PW = "orange lamp cloud 77"


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)


@pytest.fixture(scope="module")
def server_key():
    return public_key.generate_keypair()


@pytest.fixture
def chat_server(tmp_path, server_key):
    auth = AuthService(token_secret=b"s" * 32, store=JsonUserStore(tmp_path / "users.json"),
                       max_failed_attempts=3, lockout_seconds=60)
    store = MessageStore(b"k" * 32, ":memory:")
    server = ChatServer(server_key, auth, store)
    host, port = server.start()
    yield server, host, port
    server.stop()


@pytest.fixture
def data_dir(tmp_path):
    return tmp_path / "ui-data"          # shared by both users, like one repo's data/


def make_bridge(data_dir, chat_server):
    _, host, port = chat_server
    return ChatBridge(data_dir, host, port)


def wait_event(q, event, timeout=5.0, where=lambda d: True):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            item = q.get(timeout=deadline - time.time())
        except queue.Empty:
            break
        if item and item[0] == event and where(item[1]):
            return item[1]
    raise AssertionError(f"no {event!r} event")


def logged_in(data_dir, chat_server, name, pw):
    b = make_bridge(data_dir, chat_server)
    b.connect()
    b.register(name, pw)
    b.login(name, pw)
    return b


# ============================================================================
# Connect and pinning
# ============================================================================

def test_connect_shows_fingerprint_and_pin_is_remembered(data_dir, chat_server, server_key):
    from keys.key_exchange import fingerprint
    b = make_bridge(data_dir, chat_server)
    state = b.connect()
    assert state["connected"] and state["security"]["handshake"]
    assert state["server"]["fingerprint"] == fingerprint(server_key.publickey())
    assert state["server"]["pin_status"] == "new"

    b.pin()
    b2 = make_bridge(data_dir, chat_server)
    assert b2.connect()["server"]["pin_status"] == "pinned"
    b.disconnect(), b2.disconnect()


def test_changed_server_key_is_refused(data_dir, chat_server):
    _, host, port = chat_server
    b = make_bridge(data_dir, chat_server)
    b.known.set(host, port, "dead:beef:0000:0000:0000:0000:0000:0000")
    with pytest.raises(BridgeError, match="key changed"):
        b.connect()
    assert not b.state()["connected"]
    assert any(e["kind"] == "danger" for e in b.state()["log"])

    b.forget_pin(host, port)
    assert b.connect()["server"]["pin_status"] == "new"
    b.disconnect()


def test_unreachable_server_gives_a_readable_error(data_dir):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                       # nothing listens there now
    b = ChatBridge(data_dir, "127.0.0.1", port)
    with pytest.raises(BridgeError, match="could not reach"):
        b.connect()


# ============================================================================
# Register / login messages
# ============================================================================

def test_weak_password_shows_policy_errors(data_dir, chat_server):
    b = make_bridge(data_dir, chat_server)
    b.connect()
    with pytest.raises(BridgeError, match="at least 15"):
        b.register("alice", "short")
    assert b.password_check("alice", "short")
    assert b.password_check("alice", ALICE_PW) == []
    b.disconnect()


def test_lockout_message_reaches_the_user(data_dir, chat_server):
    b = make_bridge(data_dir, chat_server)
    b.connect()
    b.register("alice", ALICE_PW)
    errors = []
    for _ in range(4):
        with pytest.raises(BridgeError) as exc:
            b.login("alice", "wrong password entirely 1")
        errors.append(str(exc.value))
    assert "invalid username or password" in errors[0]
    assert "locked" in errors[-1]
    b.disconnect()


def test_login_creates_signing_key_and_hides_token(data_dir, chat_server):
    b = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    state = b.state()
    assert state["user"]["username"] == "alice"
    assert state["user"]["signing"]["enabled"]
    assert (data_dir / "keys" / "users" / "alice.pem").exists()
    dumped = json.dumps(state)
    assert b.client.token and b.client.token not in dumped
    assert ALICE_PW not in dumped
    b.disconnect()


# ============================================================================
# Chat
# ============================================================================

def test_live_message_with_verified_signature(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    bob = logged_in(data_dir, chat_server, "bob", BOB_PW)
    events = bob.subscribe()

    alice.send("bob", "hi bob, this is signed")
    msg = wait_event(events, "message")
    assert msg["from"] == "alice" and msg["body"] == "hi bob, this is signed"
    assert msg["signature"] == "verified"
    assert msg["sender_fingerprint"] == alice.user_keys.fingerprint("alice")
    assert "alice" in bob.state()["contacts"]
    assert alice.state()["conversations"]["bob"][0]["signature"] == "signed"
    alice.disconnect(), bob.disconnect()


def test_offline_message_delivered_at_login(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    bob = make_bridge(data_dir, chat_server)
    bob.connect()
    bob.register("bob", BOB_PW)
    alice.send("bob", "while you were away")
    events = bob.subscribe()
    bob.login("bob", BOB_PW)
    msg = wait_event(events, "message")
    assert msg["body"] == "while you were away" and msg["signature"] == "verified"
    alice.disconnect(), bob.disconnect()


def test_send_errors(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    with pytest.raises(BridgeError, match="unknown recipient"):
        alice.send("nobody", "hello?")
    with pytest.raises(BridgeError, match="empty"):
        alice.send("alice", "   ")
    with pytest.raises(BridgeError, match="that's you"):
        alice.add_contact("alice")
    alice.disconnect()
    with pytest.raises(BridgeError, match="not connected"):
        alice.send("bob", "x")


def test_signature_states(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    msg = {"from": "alice", "to": "bob", "body": "hi"}
    assert alice.verify(msg) == "unsigned"
    msg.update(sign_message(alice._signing_key, "alice", "bob", "hi"))
    assert alice.verify(msg) == "verified"
    assert alice.verify({**msg, "body": "changed"}) == "invalid"
    other = public_key.generate_keypair()
    forged = sign_message(other, "alice", "bob", "hi")
    assert alice.verify({**msg, **forged}) == "invalid"
    assert alice.verify({**msg, "from": "stranger"}) == "no-key"
    alice.disconnect()


def test_replayed_and_misdirected_signed_messages_flagged(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    bob = logged_in(data_dir, chat_server, "bob", BOB_PW)
    raw = {"id": 1, "from": "alice", "to": "bob", "body": "transfer approved",
           **sign_message(alice._signing_key, "alice", "bob", "transfer approved")}
    bob._add_incoming(dict(raw))
    bob._add_incoming(dict(raw))                      # the same signed message again
    statuses = [m["signature"] for m in bob.state()["conversations"]["alice"]]
    assert statuses == ["verified", "replayed"]
    assert any("REPLAY" in n["text"] for n in bob.state()["log"])

    for_carol = {"id": 2, "from": "alice", "to": "carol", "body": "hi carol",
                 **sign_message(alice._signing_key, "alice", "carol", "hi carol")}
    bob._add_incoming(for_carol)                      # a copy meant for someone else
    assert bob.state()["conversations"]["alice"][-1]["signature"] == "invalid"
    alice.disconnect(), bob.disconnect()


def test_replay_still_rejected_after_bridge_restart(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    bob = logged_in(data_dir, chat_server, "bob", BOB_PW)
    raw = {"id": 1, "from": "alice", "to": "bob", "body": "transfer approved",
           **sign_message(alice._signing_key, "alice", "bob", "transfer approved")}
    bob._add_incoming(dict(raw))
    bob.disconnect()
    assert (data_dir / "seen" / "bob.json").exists()

    bob2 = make_bridge(data_dir, chat_server)         # a fresh bridge, as after a restart
    bob2.connect()
    bob2.login("bob", BOB_PW)
    bob2._add_incoming(dict(raw))
    assert bob2.state()["conversations"]["alice"][-1]["signature"] == "replayed"
    alice.disconnect(), bob2.disconnect()


def test_corrupted_seen_file_gives_a_warning(data_dir, chat_server):
    (data_dir / "seen").mkdir(parents=True)
    (data_dir / "seen" / "bob.json").write_text("garbage")
    logged_in(data_dir, chat_server, "alice", ALICE_PW).disconnect()
    bob = logged_in(data_dir, chat_server, "bob", BOB_PW)
    assert any("Could not read the list" in n["text"] for n in bob.state()["log"])
    bob.disconnect()


def test_security_panel_reports_sizes_not_plaintext(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    logged_in(data_dir, chat_server, "bob", BOB_PW).disconnect()
    alice.send("bob", "secret words here")
    sec = alice.state()["security"]
    sent = sec["last_sent"]
    assert sent["kind"] == "MSG chat"
    assert sent["ciphertext_bytes"] == sent["plaintext_bytes"] + 8 + 12 + 16
    assert sec["last_received"]["kind"] == "MSG stored"
    assert sec["frames_sent"] >= 2 and sec["frames_received"] >= 3
    dumped = json.dumps(alice.state())
    assert "secret words here".encode().hex(" ")[:20] not in dumped
    assert alice.client.token not in dumped
    alice.disconnect()


def test_describe_frame_never_leaks_fields():
    assert describe_frame(b'{"type":"AUTH","action":"login","password":"pw"}') == "AUTH login"
    assert describe_frame(b'{"type":"MSG","token":"t","to":"b","body":"x"}') == "MSG chat"
    assert describe_frame(b'{"type":"ERROR","error":"x"}') == "ERROR"
    assert describe_frame(b"not json") == "?"


def test_server_going_away_is_reported(data_dir, chat_server):
    server, _, _ = chat_server
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    events = alice.subscribe()
    server.stop()
    state = wait_event(events, "state", where=lambda d: not d["connected"])
    assert state["user"] is None


def test_logout_clears_conversations(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    alice.add_contact("bob")
    state = alice.logout()
    assert state["user"] is None and state["contacts"] == []
    assert state["connected"]
    alice.disconnect()


# ============================================================================
# HTTP layer
# ============================================================================

@pytest.fixture
def http_bridge(data_dir, chat_server):
    import threading
    bridge = make_bridge(data_dir, chat_server)
    httpd = BridgeServer(bridge, port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.stop()


def request(httpd, method, path, body=None, headers=None, host=None):
    port = httpd.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": host or f"127.0.0.1:{port}"}
    if method == "POST":
        h.update({"Content-Type": "application/json", "X-Bridge": "1",
                  "Origin": f"http://127.0.0.1:{port}"})
    h.update(headers or {})
    data = json.dumps(body or {}).encode() if method == "POST" else None
    conn.request(method, path, body=data, headers=h)
    res = conn.getresponse()
    raw = res.read()
    conn.close()
    return res, raw


def test_binds_to_localhost_only(http_bridge):
    assert http_bridge.server_address[0] == "127.0.0.1"


def test_serves_page_with_security_headers(http_bridge):
    res, raw = request(http_bridge, "GET", "/")
    assert res.status == 200 and b"Secure Chat" in raw
    assert "default-src 'self'" in res.getheader("Content-Security-Policy")
    assert res.getheader("X-Frame-Options") == "DENY"
    res, _ = request(http_bridge, "GET", "/static/app.js")
    assert res.status == 200
    for path in ("/static/../bridge.py", "/../../app.py", "/static/%2e%2e/bridge.py",
                 "/nope.html"):
        assert request(http_bridge, "GET", path)[0].status == 404


def test_rejects_foreign_host_and_cross_site_posts(http_bridge):
    port = http_bridge.server_address[1]
    assert request(http_bridge, "GET", "/api/state", host="evil.example")[0].status == 403
    assert request(http_bridge, "POST", "/api/connect",
                   host=f"evil.example:{port}")[0].status == 403
    assert request(http_bridge, "POST", "/api/connect",
                   headers={"Origin": "http://evil.example"})[0].status == 403
    assert request(http_bridge, "POST", "/api/connect", headers={"X-Bridge": ""})[0].status \
        == 403
    assert request(http_bridge, "POST", "/api/connect",
                   headers={"Content-Type": "text/plain"})[0].status == 415
    assert not http_bridge.bridge.state()["connected"]


def test_full_flow_over_http(http_bridge):
    res, raw = request(http_bridge, "POST", "/api/connect", {})
    assert res.status == 200 and json.loads(raw)["connected"]
    res, raw = request(http_bridge, "POST", "/api/register",
                       {"username": "alice", "password": "short"})
    assert res.status == 400 and "at least 15" in json.loads(raw)["error"]
    assert request(http_bridge, "POST", "/api/register",
                   {"username": "alice", "password": ALICE_PW})[0].status == 200
    res, raw = request(http_bridge, "POST", "/api/login",
                       {"username": "alice", "password": ALICE_PW})
    assert res.status == 200
    token = http_bridge.bridge.client.token
    assert token.encode() not in raw
    res, raw = request(http_bridge, "POST", "/api/send", {"to": "ghost", "body": "hi"})
    assert res.status == 400 and json.loads(raw)["error"] == "unknown recipient"
    assert request(http_bridge, "POST", "/api/nope")[0].status == 404


def test_event_stream_sends_state_then_live_events(http_bridge):
    port = http_bridge.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/api/events", headers={"Host": f"127.0.0.1:{port}"})
    res = conn.getresponse()
    assert res.getheader("Content-Type") == "text/event-stream"
    assert res.fp.readline() == b"event: state\n"
    assert json.loads(res.fp.readline()[len(b"data: "):])["connected"] is False
    res.fp.readline()
    request(http_bridge, "POST", "/api/connect", {})
    seen = set()
    for _ in range(30):
        line = res.fp.readline()
        if line.startswith(b"event: "):
            seen.add(line[7:].strip().decode())
        if {"log", "state"} <= seen:
            break
    assert {"log", "state"} <= seen
    conn.close()


# ============================================================================
# Review fixes: keys from the server, password change, logout, session expiry
# ============================================================================

NEW_PW = "silver kite ocean 58 new"


def test_contact_keys_come_from_the_server_and_are_pinned(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    bob = logged_in(data_dir, chat_server, "bob", BOB_PW)
    # without the shared public-key file the signature still verifies: the key
    # comes from the server, not from data/keys/users/
    (data_dir / "keys" / "users" / "alice.pub.pem").unlink()
    events = bob.subscribe()
    bob.add_contact("alice")
    fp = alice.signing_status["fingerprint"]
    assert any(fp in n["text"] and "from the server" in n["text"] for n in bob.state()["log"])
    alice.send("bob", "keys from the server")
    msg = wait_event(events, "message")
    assert msg["signature"] == "verified" and msg["sender_fingerprint"] == fp
    pins = json.loads((data_dir / "contacts" / "bob.json").read_text())
    assert pins == {"alice": fp}
    alice.disconnect(), bob.disconnect()


def test_changed_contact_key_is_flagged(data_dir, chat_server):
    server, _, _ = chat_server
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    bob = logged_in(data_dir, chat_server, "bob", BOB_PW)
    bob.add_contact("alice")                              # pins alice's first key
    new_key = public_key.generate_keypair()               # the server now hands out another
    user = server.auth.store.get("alice")
    server.auth.set_public_key(user.user_id, public_key.export_public(new_key).decode())
    raw = {"id": 9, "from": "alice", "to": "bob", "body": "new key, trust me",
           **sign_message(new_key, "alice", "bob", "new key, trust me")}
    bob._add_incoming(raw)
    assert bob.state()["conversations"]["alice"][-1]["signature"] == "key-changed"
    assert any("DIFFERENT public key" in n["text"] for n in bob.state()["log"])
    alice.disconnect(), bob.disconnect()


def test_change_password_keeps_the_signing_key(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    fp = alice.signing_status["fingerprint"]
    alice.change_password(ALICE_PW, NEW_PW)
    log = " ".join(n["text"] for n in alice.state()["log"])
    assert "Password changed" in log and "re-encrypted" in log
    alice.user_keys.load_private_key("alice", NEW_PW)     # the key file uses the new one
    with pytest.raises(KeyManagerError):
        alice.user_keys.load_private_key("alice", ALICE_PW)
    alice.disconnect()

    again = make_bridge(data_dir, chat_server)
    again.connect()
    with pytest.raises(BridgeError, match="invalid username or password"):
        again.login("alice", ALICE_PW)
    state = again.login("alice", NEW_PW)
    assert state["user"]["signing"] == {"enabled": True, "fingerprint": fp}
    again.disconnect()


def test_change_password_errors(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    with pytest.raises(BridgeError, match="invalid username or password"):
        alice.change_password("not my password at all", NEW_PW)
    with pytest.raises(BridgeError, match="at least 15"):
        alice.change_password(ALICE_PW, "short")
    alice.logout()
    with pytest.raises(BridgeError, match="log in first"):
        alice.change_password(ALICE_PW, NEW_PW)
    alice.disconnect()


def test_logout_starts_a_new_connection_with_fresh_keys(data_dir, chat_server):
    alice = logged_in(data_dir, chat_server, "alice", ALICE_PW)
    logged_in(data_dir, chat_server, "bob", BOB_PW).disconnect()
    old_client = alice.client
    old_transcript = old_client.channel.transcript
    state = alice.logout()
    assert old_client.channel.sock.fileno() == -1           # old connection closed
    assert alice.client is not old_client
    assert alice.client.channel.transcript != old_transcript
    assert state["connected"] and state["user"] is None
    assert not any("lost" in n["text"] for n in state["log"])
    alice.login("alice", ALICE_PW)
    alice.send("bob", "after logging in again")
    alice.disconnect()


def test_expired_session_reconnects_and_asks_to_log_in(tmp_path, server_key, data_dir):
    class Clock:
        now = time.time()

        def __call__(self):
            return self.now
    clock = Clock()
    auth = AuthService(token_secret=b"s" * 32, store=JsonUserStore(tmp_path / "u.json"),
                       clock=clock)
    server = ChatServer(server_key, auth, MessageStore(b"k" * 32, ":memory:"))
    host, port = server.start()
    env = (server, host, port)
    bob = logged_in(data_dir, env, "bob", BOB_PW)
    events = bob.subscribe()
    clock.now += 3601                                       # bob's token expires
    alice = logged_in(data_dir, env, "alice", ALICE_PW)
    alice.send("bob", "are you there?")
    state = wait_event(events, "state", where=lambda d: d["connected"] and d["user"] is None)
    assert any("session expired" in n["text"] for n in state["log"])
    assert server.store.pending_for("bob")[0]["body"] == "are you there?"
    alice.disconnect(), bob.disconnect()
    server.stop()


def test_change_password_over_http(http_bridge):
    request(http_bridge, "POST", "/api/connect")
    request(http_bridge, "POST", "/api/register", {"username": "alice", "password": ALICE_PW})
    request(http_bridge, "POST", "/api/login", {"username": "alice", "password": ALICE_PW})
    res, raw = request(http_bridge, "POST", "/api/change-password",
                       {"old_password": "wrong wrong wrong wrong", "new_password": NEW_PW})
    assert res.status == 400 and b"invalid username or password" in raw
    res, raw = request(http_bridge, "POST", "/api/change-password",
                       {"old_password": ALICE_PW, "new_password": NEW_PW})
    assert res.status == 200 and json.loads(raw)["user"]["username"] == "alice"
