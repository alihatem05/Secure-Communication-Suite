"""Server-side security checks added after the code review:

- the server verifies RSA-PSS message signatures with the sender's registered key
  (review issues 2 and 5),
- clients get each other's public keys from the server (issue 6),
- passwords can be changed over the network (issue 3),
- expired sessions get no more messages (issue 4),
- logout closes the connection, so its session keys are discarded (issue 7).
"""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authentication import AuthService, JsonUserStore, password_utils  # noqa: E402
from crypto import block_cipher, public_key  # noqa: E402
from keys.key_exchange import fingerprint  # noqa: E402
from net.client import ChatClient, ServerError, sign_message  # noqa: E402
from net.protocol import AUTH, MSG, PING  # noqa: E402
from net.server import ChatServer  # noqa: E402
from storage.message_store import MessageStore  # noqa: E402

PW = {"alice": "purple tiger river 42", "bob": "orange lamp cloud 77",
      "mallory": "green door window 13"}
NEW_PW = "silver kite ocean 58 new"


class Clock:
    """A clock the test can move forward (token expiry)."""

    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)


@pytest.fixture(scope="module")
def server_key():
    return public_key.generate_keypair()


@pytest.fixture
def env(tmp_path, server_key, keys):
    servers, clients = [], []

    def start(**options):
        clock = Clock()
        auth = AuthService(token_secret=b"s" * 32, clock=clock,
                           store=JsonUserStore(tmp_path / f"users{len(servers)}.json"))
        store = MessageStore(block_cipher.generate_key(), ":memory:")
        server = ChatServer(server_key, auth, store, **options)
        server.start()
        servers.append(server)

        def client(name=None, register=True, with_key=True):
            c = ChatClient(*server.address, timeout=5)
            c.connect()
            clients.append(c)
            if name:
                if register:
                    c.register(name, PW[name])
                c.login(name, PW[name])
                if with_key:
                    c.set_public_key(keys(name))
            return c
        return server, client, clock

    yield start
    for c in clients:
        c.close()
    for s in servers:
        s.stop()


def raw_msg(c, to, body, **extra):
    return c._request(MSG, token=c.token, to=to, body=body, **extra)


# ============================================================================
# Issue 2 and 5: the server verifies signatures and requires them
# ============================================================================

def test_signed_message_is_accepted(env):
    _, client, _ = env()
    alice, bob = client("alice"), client("bob")
    assert alice.send_message("bob", "hello")
    assert bob.receive(timeout=5)["body"] == "hello"


def test_unsigned_message_is_refused(env):
    _, client, _ = env()
    alice, bob = client("alice"), client("bob")
    with pytest.raises(ServerError, match="must be signed"):
        raw_msg(alice, "bob", "no signature")
    assert bob.receive(timeout=0.3) is None


def test_message_signed_with_another_key_is_refused(env, keys):
    _, client, _ = env()
    alice, bob = client("alice"), client("bob")
    with pytest.raises(ServerError, match="invalid message signature"):
        alice.send_message("bob", "signed by mallory's key", signing_key=keys("mallory"))
    assert bob.receive(timeout=0.3) is None


def test_signature_over_a_different_body_is_refused(env, keys):
    _, client, _ = env()
    alice, bob = client("alice"), client("bob")
    signed = sign_message(keys("alice"), "alice", "bob", "pay 10")
    with pytest.raises(ServerError, match="invalid message signature"):
        raw_msg(alice, "bob", "pay 1000", **signed)
    signed = sign_message(keys("alice"), "alice", "mallory", "hi")   # other recipient
    with pytest.raises(ServerError, match="invalid message signature"):
        raw_msg(alice, "bob", "hi", **signed)
    assert bob.receive(timeout=0.3) is None


def test_sender_without_a_registered_key_is_refused(env, keys):
    _, client, _ = env()
    alice, _ = client("alice", with_key=False), client("bob")
    with pytest.raises(ServerError, match="register your public key"):
        alice.send_message("bob", "hi", signing_key=keys("alice"))


def test_old_timestamp_is_refused(env, keys):
    _, client, _ = env()
    alice, _ = client("alice"), client("bob")
    signed = sign_message(keys("alice"), "alice", "bob", "old",
                          signed_at=int(time.time()) - 3600)
    with pytest.raises(ServerError, match="timestamp"):
        raw_msg(alice, "bob", "old", **signed)


def test_resent_signed_message_is_refused(env, keys):
    _, client, _ = env()
    alice, bob = client("alice"), client("bob")
    signed = sign_message(keys("alice"), "alice", "bob", "pay 10")
    raw_msg(alice, "bob", "pay 10", **signed)
    with pytest.raises(ServerError, match="already sent"):
        raw_msg(alice, "bob", "pay 10", **signed)
    assert bob.receive(timeout=5)["body"] == "pay 10"
    assert bob.receive(timeout=0.3) is None


def test_unsigned_messages_allowed_only_if_the_server_says_so(env):
    _, client, _ = env(require_signatures=False)
    alice, bob = client("alice", with_key=False), client("bob")
    raw_msg(alice, "bob", "legacy, unsigned")
    assert bob.receive(timeout=5)["signature"] is None


def test_set_public_key_checks_the_key(env, keys):
    _, client, _ = env()
    anonymous = client()
    with pytest.raises(ServerError, match="log in first"):
        anonymous.set_public_key(keys("alice"))
    alice = client("alice", with_key=False)
    for bad in ("not a key", 42, public_key.export_public(keys("alice")).decode()[:100]):
        with pytest.raises(ServerError, match="public_key"):
            alice._request(AUTH, action="set_public_key", public_key=bad)
    private_pem = keys("alice").export_key().decode()
    with pytest.raises(ServerError, match="public RSA key"):
        alice._request(AUTH, action="set_public_key", public_key=private_pem)
    from Crypto.PublicKey import RSA
    small = RSA.generate(1024).publickey().export_key().decode()
    with pytest.raises(ServerError, match="2048"):
        alice._request(AUTH, action="set_public_key", public_key=small)
    assert alice.set_public_key(keys("alice")) == fingerprint(keys("alice"))


# ============================================================================
# Issue 6: public keys come from the server
# ============================================================================

def test_public_keys_are_served_by_the_server(env, keys):
    _, client, _ = env()
    alice, _ = client("alice"), client("bob")
    key, fp = alice.get_public_key("bob")
    assert key.export_key() == keys("bob").publickey().export_key()
    assert fp == fingerprint(keys("bob"))
    assert alice.get_public_key("BOB")[1] == fp                 # names are case-insensitive
    client("mallory", with_key=False)
    with pytest.raises(ServerError, match="no public key"):
        alice.get_public_key("mallory")
    with pytest.raises(ServerError, match="no public key"):
        alice.get_public_key("nobody")


def test_key_lookup_needs_login(env):
    _, client, _ = env()
    client("bob")
    with pytest.raises(ServerError, match="not logged in"):
        client().get_public_key("bob")


# ============================================================================
# Issue 3: change the password over the network
# ============================================================================

def test_change_password_over_the_network(env):
    _, client, _ = env()
    alice = client("alice")
    other_session = client("alice", register=False)
    old_token = alice.token
    alice.change_password(PW["alice"], NEW_PW)
    assert alice.token != old_token
    assert alice.send_message("alice", "note to self")      # this session goes on
    with pytest.raises((ServerError, ConnectionError)):     # the other session is over
        other_session.send_message("alice", "old session")
    fresh = client()
    with pytest.raises(ServerError, match="invalid username or password"):
        fresh.login("alice", PW["alice"])
    fresh.login("alice", NEW_PW)


def test_change_password_checks_old_password_and_policy(env):
    _, client, _ = env()
    alice = client("alice")
    with pytest.raises(ServerError, match="invalid username or password"):
        alice.change_password("not my password at all", NEW_PW)
    with pytest.raises(ServerError, match="at least 15"):
        alice.change_password(PW["alice"], "short")
    with pytest.raises(ServerError, match="log in first"):
        client()._request(AUTH, action="change_password", old_password=PW["alice"],
                          new_password=NEW_PW)
    alice.send_message("alice", "still logged in")


# ============================================================================
# Issue 4: expired sessions get nothing more
# ============================================================================

def test_expired_recipient_gets_no_messages_until_next_login(env):
    server, client, clock = env()
    bob = client("bob")
    clock.now += 3601                                       # bob's token has expired
    alice = client("alice")                                 # alice logs in after that
    alice.send_message("bob", "for bob's next login")
    assert bob.receive(timeout=5) is None                   # connection closed instead
    assert bob.session_expired
    assert "bob" not in server._online
    assert [m["body"] for m in server.store.pending_for("bob")] == ["for bob's next login"]
    bob_again = client("bob", register=False)
    assert bob_again.receive(timeout=5)["body"] == "for bob's next login"


def test_expired_session_is_closed_on_its_next_frame(env):
    _, client, clock = env()
    bob = client("bob")
    clock.now += 3601
    bob.channel.send(PING)
    assert bob.receive(timeout=5) is None
    assert bob.session_expired


def test_password_change_ends_delivery_to_old_sessions(env):
    server, client, _ = env()
    old = client("bob")
    new = client("bob", register=False)            # the latest login gets messages
    new.change_password(PW["bob"], NEW_PW)
    server._online["bob"]["channel"] = old.channel  # pretend the old one is the target
    server._online["bob"]["token"] = old.token
    client("alice").send_message("bob", "secret")
    assert [m["body"] for m in server.store.pending_for("bob")] == ["secret"]


# ============================================================================
# Issue 7: logout throws the connection (and its session keys) away
# ============================================================================

def test_logout_closes_the_connection(env):
    server, client, _ = env()
    alice = client("alice")
    alice.logout()
    assert alice.channel.sock.fileno() == -1
    assert "alice" not in server._online
    again = client("alice", register=False)                # a new handshake works
    assert again.channel.transcript != alice.channel.transcript


def test_second_login_on_the_same_connection_is_refused(env):
    _, client, _ = env()
    alice = client("alice")
    client("bob")
    with pytest.raises(ServerError, match="log out first"):
        alice.login("bob", PW["bob"])
