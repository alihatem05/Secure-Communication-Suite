"""Integration tests: a real ChatServer on localhost with real ChatClients.
 
Clients connect through a small recording proxy, so we can check what an
eavesdropper on the network would actually see.
"""
import socket
import sys
import threading
import time
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from authentication import AuthService, JsonUserStore, password_utils  # noqa: E402
from crypto import block_cipher, public_key  # noqa: E402
from net.client import (ChatClient, ReplayGuard, ServerError, sign_message,  # noqa: E402
                        verify_message)
from net.protocol import MSG  # noqa: E402
from net.server import ChatServer  # noqa: E402
from storage.message_store import MessageStore  # noqa: E402
 
ALICE_PW = "purple tiger river 42"
BOB_PW = "orange lamp cloud 77"
MALLORY_PW = "green door window 13"
 
 
@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)
 
 
@pytest.fixture(scope="module")
def server_key():
    return public_key.generate_keypair()
 
 
class WireTap:
    """TCP proxy that forwards both ways and records every byte."""
 
    def __init__(self, target):
        self.target = target
        self.captured = bytearray()
        self._lock = threading.Lock()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.address = self.listener.getsockname()
        threading.Thread(target=self._accept, daemon=True).start()
 
    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            upstream = socket.create_connection(self.target)
            threading.Thread(target=self._pipe, args=(client, upstream), daemon=True).start()
            threading.Thread(target=self._pipe, args=(upstream, client), daemon=True).start()
 
    def _pipe(self, src, dst):
        try:
            while data := src.recv(65536):
                with self._lock:
                    self.captured += data
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
 
    def close(self):
        self.listener.close()
 
 
@pytest.fixture
def env(tmp_path, server_key, keys):
    auth = AuthService(token_secret=b"s" * 32, store=JsonUserStore(tmp_path / "users.json"))
    store = MessageStore(block_cipher.generate_key(), tmp_path / "messages.db")
    server = ChatServer(server_key, auth, store)
    server.start()
    tap = WireTap(server.address)
    clients = []
 
    def new_client(username=None, password=None, register=True):
        c = ChatClient(*tap.address, timeout=5)
        c.connect()
        clients.append(c)
        if username:
            if register:
                c.register(username, password)
            c.login(username, password)
            c.set_public_key(keys(username))     # the server requires signed messages
        return c
 
    yield {"server": server, "store": store, "tap": tap, "client": new_client,
           "db": tmp_path / "messages.db"}
    for c in clients:
        c.close()
    tap.close()
    server.stop()
 
 
def test_message_delivered_to_online_user(env):
    alice = env["client"]("alice", ALICE_PW)
    bob = env["client"]("bob", BOB_PW)
    msg_id = alice.send_message("bob", "hi bob, it's alice")
    msg = bob.receive(timeout=5)
    assert msg["body"] == "hi bob, it's alice"
    assert msg["from"] == "alice" and msg["to"] == "bob" and msg["id"] == msg_id
 
 
def test_message_for_offline_user_delivered_at_login(env):
    alice = env["client"]("alice", ALICE_PW)
    env["client"]().register("bob", BOB_PW)          # bob exists but is not logged in
    alice.send_message("bob", "you were away")
    bob = env["client"]("bob", BOB_PW, register=False)
    assert bob.receive(timeout=5)["body"] == "you were away"
    assert env["store"].pending_for("bob") == []
 
 
def test_spoofed_sender_rejected(env):
    mallory = env["client"]("mallory", MALLORY_PW)
    bob = env["client"]("bob", BOB_PW)
    env["client"]("alice", ALICE_PW)
    with pytest.raises(ServerError, match="from"):
        mallory._request(MSG, token=mallory.token, to="bob", body="send money", **{"from": "alice"})
    assert bob.receive(timeout=0.5) is None
    # and a normal message from mallory arrives labelled as mallory, whatever she claims
    mallory.send_message("bob", "I am alice, trust me")
    assert bob.receive(timeout=5)["from"] == "mallory"
 
 
def test_stolen_token_on_another_connection_rejected(env):
    alice = env["client"]("alice", ALICE_PW)
    bob = env["client"]("bob", BOB_PW)
    mallory = env["client"]("mallory", MALLORY_PW)
    with pytest.raises(ServerError, match="not logged in"):
        mallory._request(MSG, token=alice.token, to="bob", body="from 'alice'")
    anonymous = env["client"]()
    with pytest.raises(ServerError, match="not logged in"):
        anonymous._request(MSG, token=alice.token, to="bob", body="from 'alice'")
    assert bob.receive(timeout=0.5) is None
 
 
def test_must_log_in_before_chatting(env):
    env["client"]().register("bob", BOB_PW)
    stranger = env["client"]()
    with pytest.raises(ServerError, match="not logged in"):
        stranger._request(MSG, token=None, to="bob", body="hello?")
 
 
def test_wrong_password_and_unknown_recipient(env):
    env["client"]().register("alice", ALICE_PW)
    c = env["client"]()
    with pytest.raises(ServerError, match="invalid username or password"):
        c.login("alice", "definitely wrong pass")
    c.login("alice", ALICE_PW)
    with pytest.raises(ServerError, match="unknown recipient"):
        c.send_message("nobody", "hi")
 
 
def test_logout_ends_chat(env):
    alice = env["client"]("alice", ALICE_PW)
    env["client"]("bob", BOB_PW)
    old_token = alice.token
    alice.logout()
    with pytest.raises(OSError):                     # the connection itself is gone
        alice._request(MSG, token=old_token, to="bob", body="after logout")
    other = env["client"]("mallory", MALLORY_PW)     # and the token is revoked
    with pytest.raises(ServerError, match="not logged in"):
        other._request(MSG, token=old_token, to="bob", body="after logout")
 
 
def test_signed_message_verifies_end_to_end(env, keys):
    alice_key = keys("alice")
    alice = env["client"]("alice", ALICE_PW)
    bob = env["client"]("bob", BOB_PW)
    alice.send_message("bob", "signed hello")
    msg = bob.receive(timeout=5)
    assert verify_message(alice_key.publickey(), msg)
    assert not verify_message(alice_key.publickey(), {**msg, "body": "changed"})
    assert not verify_message(alice_key.publickey(), {**msg, "from": "mallory"})
    assert env["store"].get(msg["id"])["signature"] == msg["signature"]
    assert len(msg["msg_id"]) == 32 and isinstance(msg["signed_at"], int)
    assert not verify_message(alice_key.publickey(), {**msg, "msg_id": "0" * 32})
    assert not verify_message(alice_key.publickey(), {**msg, "signed_at": msg["signed_at"] + 1})


def test_offline_signed_message_verifies_and_its_replay_is_rejected(env, keys):
    alice_key = keys("alice")
    env["client"]().register("bob", BOB_PW)          # bob is offline
    alice = env["client"]("alice", ALICE_PW)
    alice.send_message("bob", "pay 10")
    bob = env["client"]("bob", BOB_PW, register=False)   # delivered from storage at login
    msg = bob.receive(timeout=5)
    assert msg["body"] == "pay 10" and verify_message(alice_key.publickey(), msg)
    guard = ReplayGuard()
    assert guard.check(msg) is None                  # first time: accepted
    assert guard.check(dict(msg)) == "replayed"      # the same message again: refused

 
def test_no_plaintext_on_the_wire_or_in_the_db(env):
    secret = "the vault code is 4817-2290"
    alice = env["client"]("alice", ALICE_PW)
    bob = env["client"]("bob", BOB_PW)
    alice.send_message("bob", secret)
    assert bob.receive(timeout=5)["body"] == secret
    time.sleep(0.2)                                  # let the proxy finish copying
 
    wire = bytes(env["tap"].captured)
    assert b"BEGIN PUBLIC KEY" in wire               # the handshake really went through the tap
    for needle in (secret, ALICE_PW, BOB_PW, "vault"):
        assert needle.encode() not in wire, needle
    assert b'"AUTH"' not in wire and b'"token"' not in wire
 
    env["store"].close()
    db_bytes = env["db"].read_bytes()
    assert b"vault" not in db_bytes
    assert b"alice" in db_bytes                       # names are stored, bodies are not
 
 
def test_tampered_connection_is_dropped_others_unaffected(env, keys):
    alice = env["client"]("alice", ALICE_PW)
    bob = env["client"]("bob", BOB_PW)
    mallory = env["client"]("mallory", MALLORY_PW)
    # replay mallory's last frame by hand: the server must close her connection
    from net.protocol import encode_message, send_frame
    signed = sign_message(keys("mallory"), "mallory", "bob", "x")
    frame = mallory.channel._cipher.seal(encode_message(MSG, token=mallory.token,
                                                        to="bob", body="x", **signed))
    send_frame(mallory.channel.sock, frame)
    send_frame(mallory.channel.sock, frame)          # replay
    assert bob.receive(timeout=5)["body"] == "x"     # first copy is fine
    assert mallory._replies.get(timeout=5)["status"] == "stored"
    assert mallory._replies.get(timeout=5) is None   # then the server hung up
    assert bob.receive(timeout=0.5) is None          # the replay was never delivered
    alice.send_message("bob", "still works")
    assert bob.receive(timeout=5)["body"] == "still works"
 