"""Tests for the command-line client (net.client.main), driven with scripted input
against a real ChatServer on localhost."""
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authentication import AuthService, JsonUserStore, password_utils  # noqa: E402
from crypto import block_cipher, public_key  # noqa: E402
from net import client as cli  # noqa: E402
from net.client import ChatClient  # noqa: E402
from net.server import ChatServer  # noqa: E402
from storage.message_store import MessageStore  # noqa: E402

ALICE_PW = "purple tiger river 42"
BOB_PW = "orange lamp cloud 77"


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)


@pytest.fixture(autouse=True)
def cli_data_dir(tmp_path, monkeypatch):
    """The CLI keeps its signing key and seen ids here, not in the real data/."""
    path = tmp_path / "cli-data"
    monkeypatch.setattr(cli, "DEFAULT_DATA_DIR", path)
    return path


@pytest.fixture(scope="module")
def server_key():
    return public_key.generate_keypair()


@pytest.fixture
def server(tmp_path, server_key):
    auth = AuthService(token_secret=b"s" * 32, store=JsonUserStore(tmp_path / "users.json"))
    srv = ChatServer(server_key, auth, MessageStore(block_cipher.generate_key(), ":memory:"))
    srv.start()
    yield srv
    srv.stop()


@pytest.fixture
def other(server, keys):
    """Another logged-in user (bob), using the normal ChatClient."""
    made = []

    def make(name="bob", password=BOB_PW, register=True):
        c = ChatClient(*server.address, timeout=5)
        c.connect()
        if register:
            c.register(name, password)
        c.login(name, password)
        c.set_public_key(keys(name))
        made.append(c)
        return c
    yield make
    for c in made:
        c.close()


class Script:
    """Plays the user's side: answers input() and getpass() from a list, and keeps
    everything the CLI prints. A step can be a function, run before the next line."""

    def __init__(self, monkeypatch, steps, password=ALICE_PW):
        self.steps = list(steps)
        self.printed: list[str] = []
        self.got_line = threading.Event()
        monkeypatch.setattr("builtins.input", self.input)
        monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": password)
        monkeypatch.setattr(cli, "print", self.print, raising=False)

    def input(self, prompt=""):
        while self.steps and callable(self.steps[0]):
            self.steps.pop(0)()
        if not self.steps:
            raise EOFError
        return self.steps.pop(0)

    def print(self, *args, **kwargs):
        self.printed.append(" ".join(str(a) for a in args))
        self.got_line.set()

    def wait_for(self, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if any(text in line for line in self.printed):
                return True
            time.sleep(0.02)
        return False

    @property
    def output(self):
        return "\n".join(self.printed)


def run_cli(server, *extra):
    cli.main(["--port", str(server.address[1]), *extra])


def test_register_login_send_and_quit(server, other, monkeypatch):
    bob = other()
    script = Script(monkeypatch, ["alice", "y", "bob: hello from the CLI", ""])
    run_cli(server)
    assert "Connected. Server fingerprint:" in script.output
    assert "Logged in." in script.output
    msg = bob.receive(timeout=5)
    assert msg["from"] == "alice" and msg["body"] == "hello from the CLI"


def test_receives_messages_while_typing(server, other, monkeypatch):
    bob = other()
    script = None

    def bob_writes_and_cli_shows_it():
        bob.send_message("alice", "hi alice")
        assert script.wait_for("[bob] hi alice")

    script = Script(monkeypatch, ["alice", "y", bob_writes_and_cli_shows_it, ""])
    run_cli(server)
    assert "[bob] hi alice" in script.output


def test_login_existing_account_without_registering(server, other, monkeypatch):
    other("alice", ALICE_PW).close()                      # alice already exists
    bob = other()
    script = Script(monkeypatch, ["alice", "n", "bob: back again", ""])
    run_cli(server)
    assert "Logged in." in script.output
    assert bob.receive(timeout=5)["body"] == "back again"


def test_wrong_password_exits_with_error(server, other, monkeypatch):
    other("alice", ALICE_PW).close()
    script = Script(monkeypatch, ["alice", "n"], password="definitely the wrong one")
    with pytest.raises(SystemExit) as exc:
        run_cli(server)
    assert exc.value.code == 1
    assert "error: invalid username or password" in script.output


def test_weak_password_at_register_exits_with_error(server, monkeypatch):
    script = Script(monkeypatch, ["alice", "y"], password="short")
    with pytest.raises(SystemExit):
        run_cli(server)
    assert "error: password must be at least 15 characters" in script.output


def test_send_errors_are_shown_and_the_cli_keeps_going(server, other, monkeypatch):
    bob = other()
    script = Script(monkeypatch, ["alice", "y",
                                  "nobody: hello?",           # unknown recipient
                                  "no colon here",            # bad format
                                  "bob:   ",                  # empty body
                                  "bob: this one works", ""])
    run_cli(server)
    assert "error: unknown recipient" in script.output
    assert script.output.count("format:  recipient: message") == 2
    assert bob.receive(timeout=5)["body"] == "this one works"


def test_end_of_input_quits_cleanly(server, monkeypatch):
    script = Script(monkeypatch, ["alice", "y"])           # input ends after login
    run_cli(server)
    assert "Logged in." in script.output


def test_end_of_input_before_login_quits_cleanly(server, monkeypatch):
    Script(monkeypatch, [])                                 # nothing typed at all
    run_cli(server)                                         # returns, no traceback


def test_server_not_reachable(monkeypatch, server):
    script = Script(monkeypatch, [])
    port = server.address[1]
    server.stop()
    with pytest.raises(SystemExit) as exc:
        cli.main(["--port", str(port)])
    assert exc.value.code == 1
    assert "could not connect" in script.output


def test_wrong_pinned_fingerprint_refused(server, monkeypatch):
    script = Script(monkeypatch, [])
    with pytest.raises(SystemExit):
        run_cli(server, "--fingerprint", "0000:0000:0000:0000:0000:0000:0000:0000")
    assert "server key changed" in script.output


def test_connection_closed_by_server_while_typing(server, monkeypatch):
    script = Script(monkeypatch, ["alice", "y", lambda: server.stop(), "bob: anyone?",
                                  "never sent"])
    run_cli(server)
    assert "connection closed by the server" in script.output


# ----------------------------------------------------------------------------
# Signing (review issue 5): the CLI signs too, and checks what it receives
# ----------------------------------------------------------------------------

def test_cli_signs_its_messages_with_a_registered_key(server, other, monkeypatch,
                                                      cli_data_dir):
    from net.client import verify_message
    bob = other()
    script = Script(monkeypatch, ["alice", "y", "bob: signed from the CLI", ""])
    run_cli(server)
    assert "Your signing key:" in script.output
    assert (cli_data_dir / "keys" / "users" / "alice.pem").exists()
    msg = bob.receive(timeout=5)
    alice_key, fp = bob.get_public_key("alice")          # registered with the server
    assert verify_message(alice_key, msg) and fp in script.output


def test_cli_checks_signatures_on_incoming_messages(server, other, monkeypatch):
    bob = other()
    script = None

    def bob_writes():
        bob.send_message("alice", "verified hello")
        assert script.wait_for("verified hello")

    script = Script(monkeypatch, ["alice", "y", bob_writes, ""])
    run_cli(server)
    assert "[bob] verified hello   (signature verified)" in script.output


def test_cli_key_file_with_another_password_is_an_error(server, monkeypatch, cli_data_dir):
    from keys.key_manager import KeyManager
    KeyManager(cli_data_dir / "keys" / "users").create_keys("alice", "some other password 1")
    script = Script(monkeypatch, ["alice", "y"])
    with pytest.raises(SystemExit) as exc:
        run_cli(server)
    assert exc.value.code == 1 and "wrong password or corrupted key file" in script.output
