"""Server robustness: storage errors, stuck recipients, idle timeouts and PING.

The server runs with tiny timeouts here so the tests stay fast.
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
from net.client import ChatClient, ServerError  # noqa: E402
from net.protocol import PING, ProtocolError, encode_message  # noqa: E402
from net.server import ChatServer  # noqa: E402
from storage.message_store import MessageStore, MessageStoreError  # noqa: E402

PW = {"alice": "purple tiger river 42", "bob": "orange lamp cloud 77",
      "carol": "green door window 13", "dave": "silver kite ocean 58"}


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)


@pytest.fixture(scope="module")
def server_key():
    return public_key.generate_keypair()


@pytest.fixture
def make_server(tmp_path, server_key, keys):
    servers, clients = [], []

    def start(**timeouts):
        auth = AuthService(token_secret=b"s" * 32, store=JsonUserStore(tmp_path / "users.json"))
        store = MessageStore(block_cipher.generate_key(), tmp_path / f"m{len(servers)}.db")
        server = ChatServer(server_key, auth, store, **timeouts)
        server.start()
        servers.append(server)

        def client(name=None, register=True):
            c = ChatClient(*server.address, timeout=5)
            c.connect()
            clients.append(c)
            if name:
                if register:
                    c.register(name, PW[name])
                c.login(name, PW[name])
                c.set_public_key(keys(name))
            return c
        return server, client

    yield start
    for c in clients:
        c.close()
    for s in servers:
        s.stop()


def wait_until(condition, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


def is_closed(sock: socket.socket, timeout=5.0) -> bool:
    """True if the server closes this raw socket within `timeout` seconds."""
    sock.settimeout(timeout)
    try:
        return sock.recv(1) == b""
    except ConnectionError:
        return True
    except socket.timeout:
        return False


# ============================================================================
# 1. Storage errors fail one request, not the connection
# ============================================================================

def test_storage_error_does_not_kill_the_connection(make_server, monkeypatch):
    server, client = make_server()
    client("bob").close()
    alice = client("alice")
    real_save = server.store.save

    def broken_save(*args, **kwargs):
        raise MessageStoreError("disk problem")
    monkeypatch.setattr(server.store, "save", broken_save)
    with pytest.raises(ServerError, match="storage error"):
        alice.send_message("bob", "first try")

    monkeypatch.setattr(server.store, "save", real_save)
    assert alice.send_message("bob", "second try")       # same connection still works


def test_unreadable_stored_message_is_skipped_at_login(make_server):
    server, client = make_server()
    client("bob").close()
    alice = client("alice")
    bad_id = alice.send_message("bob", "this row gets corrupted")
    alice.send_message("bob", "this one is fine")
    with server.store._lock, server.store._db:
        server.store._db.execute("UPDATE messages SET body = ? WHERE id = ?",
                                 (b"\x00" * 40, bad_id))
    bob = client("bob", register=False)                  # login delivers what it can
    msg = bob.receive(timeout=5)
    assert msg["body"] == "this one is fine"
    assert bob.send_message("alice", "still connected")


# ============================================================================
# 2. A stuck recipient doesn't block delivery to anyone else
# ============================================================================

class StuckChannel:
    """Stands in for a recipient that stopped reading: send() hangs, then times out
    the way a socket with io_timeout does."""

    def __init__(self, delay):
        self.delay, self.closed = delay, False
        self.started = threading.Event()

    def send(self, *args, **kwargs):
        self.started.set()
        time.sleep(self.delay)
        raise socket.timeout("timed out")

    def close(self):
        self.closed = True


def test_stuck_recipient_does_not_block_others(make_server):
    server, client = make_server()
    alice, dave = client("alice"), client("dave")
    client("bob")
    carol = client("carol")
    stuck = StuckChannel(delay=2.0)
    server._online["bob"]["channel"] = stuck              # bob stops reading

    threading.Thread(target=alice.send_message, args=("bob", "to the stuck one"),
                     daemon=True).start()
    assert stuck.started.wait(5)                          # alice's thread is now stuck
    start = time.time()
    dave.send_message("carol", "hello carol")
    msg = carol.receive(timeout=5)
    assert msg["body"] == "hello carol"
    assert time.time() - start < 1.5                      # didn't wait for bob's send

    assert wait_until(lambda: stuck.closed)               # bob is disconnected...
    pending = server.store.pending_for("bob")             # ...and his message kept
    assert [m["body"] for m in pending] == ["to the stuck one"]


def test_message_is_sent_once_even_if_delivery_races(make_server):
    server, client = make_server()
    client("bob").close()
    alice = client("alice")
    alice.send_message("bob", "only once please")
    stored = server.store.pending_for("bob")[0]
    assert server.store.claim_delivery(stored["id"]) is True
    assert server.store.claim_delivery(stored["id"]) is False   # a second sender skips it
    server.store.release_delivery(stored["id"])
    assert server.store.pending_for("bob")[0]["id"] == stored["id"]


# ============================================================================
# 3. Idle connections are closed and their slot freed
# ============================================================================

def test_idle_connection_before_handshake_is_closed_and_slot_freed(make_server):
    server, client = make_server(auth_timeout=0.5, max_clients=1)
    idle = socket.create_connection(server.address)       # takes the only slot
    assert wait_until(lambda: len(server._clients) == 1)
    with pytest.raises((ProtocolError, OSError)):          # server is full
        client()
    assert is_closed(idle)                                 # closed after ~0.5 s
    assert wait_until(lambda: len(server._clients) == 0)
    assert client()                                        # the slot is free again
    idle.close()


def test_idle_client_before_login_is_disconnected(make_server):
    server, client = make_server(auth_timeout=0.5)
    c = client()                                           # handshake, then nothing
    assert c.receive(timeout=5) is None                    # connection closed
    with pytest.raises((ConnectionError, OSError)):
        c.register("alice", PW["alice"])


def test_idle_client_after_login_is_disconnected(make_server):
    server, client = make_server(auth_timeout=5, idle_timeout=0.5)
    c = client("alice")
    assert c.receive(timeout=5) is None
    assert wait_until(lambda: "alice" not in server._online)


def test_active_client_is_not_disconnected(make_server):
    server, client = make_server(auth_timeout=5, idle_timeout=0.6)
    client("bob").close()
    alice = client("alice")
    for i in range(6):                                     # 1.8 s in total, but never
        time.sleep(0.3)                                    # 0.6 s without a frame
        alice.send_message("bob", f"message {i}")


# ============================================================================
# 4. PING keeps a session open
# ============================================================================

def test_ping_keeps_session_alive(make_server, keys):
    server, client = make_server(auth_timeout=0.6, idle_timeout=0.6)
    client("bob").close()
    alice = client()
    alice.start_keepalive(interval=0.2)
    time.sleep(1.2)                                        # twice the timeout
    alice.register("alice", PW["alice"])                   # still connected before login
    alice.login("alice", PW["alice"])
    alice.set_public_key(keys("alice"))
    time.sleep(1.2)
    assert alice.send_message("bob", "still here")         # and after login
    assert "alice" in server._online


def test_ping_gets_no_reply(make_server):
    server, client = make_server()
    alice = client("alice")
    alice.ping()
    assert alice._replies.empty() and alice.receive(timeout=0.3) is None
    alice.register("dave", PW["dave"])                     # next request gets its own reply


def test_ping_is_a_valid_message_type():
    assert b'"PING"' in encode_message(PING)
