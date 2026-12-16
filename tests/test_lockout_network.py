"""Account lockout over the network: a real ChatServer and real ChatClients."""
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authentication import AuthService, JsonUserStore, password_utils  # noqa: E402
from crypto import block_cipher, public_key  # noqa: E402
from net.client import ChatClient, ServerError  # noqa: E402
from net.server import ChatServer  # noqa: E402
from storage.message_store import MessageStore  # noqa: E402

PW = "purple tiger river 42"
WRONG = "not the right passphrase"
LOCKOUT = 60                                   # seconds, on a fake clock


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)


class FakeClock:
    def __init__(self):
        self.now = 1_800_000_000.0
        self._lock = threading.Lock()

    def __call__(self):
        with self._lock:
            return self.now

    def advance(self, seconds):
        with self._lock:
            self.now += seconds


@pytest.fixture
def env(tmp_path):
    clock = FakeClock()
    auth = AuthService(token_secret=b"s" * 32, store=JsonUserStore(tmp_path / "users.json"),
                       max_failed_attempts=5, lockout_seconds=LOCKOUT, clock=clock)
    server = ChatServer(public_key.generate_keypair(), auth,
                        MessageStore(block_cipher.generate_key(), ":memory:"))
    server.start()
    clients = []

    def client():
        c = ChatClient(*server.address, timeout=10)
        c.connect()
        clients.append(c)
        return c

    client().register("alice", PW)
    yield {"client": client, "clock": clock, "auth": auth}
    for c in clients:
        c.close()
    server.stop()


def login_error(c, password) -> str:
    with pytest.raises(ServerError) as exc:
        c.login("alice", password)
    return str(exc.value)


def test_five_wrong_passwords_lock_the_account(env):
    c = env["client"]()
    for _ in range(4):
        assert login_error(c, WRONG) == "invalid username or password"
    assert "account locked" in login_error(c, WRONG)          # the 5th locks it


def test_correct_password_refused_while_locked_then_accepted(env):
    c = env["client"]()
    for _ in range(5):
        login_error(c, WRONG)
    error = login_error(c, PW)                                 # right password, still locked
    assert "account locked, try again in" in error
    env["clock"].advance(LOCKOUT - 1)
    assert "account locked" in login_error(c, PW)              # 1 s before the end
    env["clock"].advance(2)
    c.login("alice", PW)                                       # lockout over
    assert c.username == "alice"


def test_lock_applies_to_every_connection(env):
    first, second = env["client"](), env["client"]()
    for _ in range(5):
        login_error(first, WRONG)
    assert "account locked" in login_error(second, PW)         # a new connection too


def test_success_resets_the_counter(env):
    c = env["client"]()
    for _ in range(4):
        login_error(c, WRONG)
    c.login("alice", PW)
    other = env["client"]()
    for _ in range(4):                                         # 4 more are allowed again
        assert login_error(other, WRONG) == "invalid username or password"


def test_parallel_connections_cannot_skip_the_counter(env):
    clients = [env["client"]() for _ in range(12)]
    errors, start = [], threading.Barrier(len(clients))

    def attack(c):
        start.wait()                                           # all at the same moment
        errors.append(login_error(c, WRONG))

    threads = [threading.Thread(target=attack, args=(c,)) for c in clients]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert len(errors) == 12
    # exactly 4 guesses were checked; the 5th locked it and the rest were refused
    assert errors.count("invalid username or password") == 4
    assert sum("account locked" in e for e in errors) == 8
    assert "account locked" in login_error(env["client"](), PW)
