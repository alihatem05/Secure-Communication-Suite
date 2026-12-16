"""Minimal chat client, mainly to demonstrate and test the server.
 
    client = ChatClient("127.0.0.1", 5000)
    print(client.connect())                 # server fingerprint: check it once, then pin it
    client.register("alice", "purple tiger river 42")
    client.login("alice", "purple tiger river 42")
    client.set_public_key(my_rsa_key)       # signing key; the server requires signatures
    client.send_message("bob", "hi bob")    # signed with my_rsa_key
    msg = client.receive(timeout=5)         # {"from": ..., "to": ..., "body": ..., ...}
 
A background thread reads every frame: chat messages pushed by the server go to an
inbox (receive()), everything else is the answer to our last request.
 
Per-user signatures: set_public_key(<your RSA private key>) registers the public half
with the server and makes send_message() sign every message. The server verifies the
signature before it stores the message, and the recipient checks it again with
verify_message() and the sender's public key from get_public_key(). The signature
covers sender, recipient, body, a random message id and the time it was signed, so
the server (or anyone with the storage key) can't change the text or claim another
sender without it showing. To stop an old signed message being re-sent, the
recipient also runs it through a ReplayGuard, which refuses an id it has already
seen and a timestamp outside the allowed window.

Run it:   python -m net.client --port 5000 [--fingerprint ab12:...]   (from src/)
          or:  python app.py client                                   (from the repo root)
"""
import argparse
import base64
import getpass
import json
import logging
import os
import queue
import re
import secrets
import socket
import threading
import tempfile
import time
from collections import OrderedDict
from pathlib import Path

from Crypto.PublicKey import RSA
 
from crypto import public_key
from keys.key_exchange import fingerprint as key_fingerprint
from keys.key_manager import KeyManager, KeyManagerError

from .protocol import AUTH, ERROR, KEY, MSG, PING, ProtocolError
from .secure_channel import client_handshake

DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "data"

log = logging.getLogger("net.client")
 
 
class ServerError(Exception):
    """The server answered a request with ERROR."""
 
 
# ============================================================================
# Message signatures (end-to-end, optional)
# ============================================================================
 
MSG_ID_BYTES = 16                       # random id: 32 hex characters
SIG_MAX_AGE = 7 * 24 * 3600             # a signed message is accepted for 7 days
                                        # (long enough for offline delivery)
SIG_MAX_CLOCK_SKEW = 5 * 60             # tolerate clocks up to 5 minutes apart
SEEN_IDS_LIMIT = 10_000                 # ids remembered per receiver
KEEPALIVE_INTERVAL = 20.0               # seconds between PINGs; well under the
                                        # server's 30 s timeout before login
_MSG_ID = re.compile(r"^[0-9a-f]{32}$")


def signed_bytes(sender: str, recipient: str, body: str, msg_id: str,
                 signed_at: int) -> bytes:
    return b"chat-msg-v2|" + json.dumps([sender, recipient, body, msg_id, signed_at]
                                        ).encode("utf-8")


def sign_message(private_key: RSA.RsaKey, sender: str, recipient: str, body: str,
                 msg_id: str | None = None, signed_at: int | None = None) -> dict:
    """Sign a message. Returns the fields to send with it:
    {"signature": ..., "msg_id": ..., "signed_at": ...}. A fresh random id and the
    current time are used unless given (giving them is only for tests)."""
    msg_id = secrets.token_hex(MSG_ID_BYTES) if msg_id is None else msg_id
    signed_at = int(time.time()) if signed_at is None else signed_at
    sig = public_key.sign(private_key, signed_bytes(sender, recipient, body, msg_id, signed_at))
    return {"signature": base64.b64encode(sig).decode("ascii"),
            "msg_id": msg_id, "signed_at": signed_at}


def verify_message(sender_public: RSA.RsaKey, msg: dict) -> bool:
    """True if a received message carries a valid signature by sender_public.

    This checks the signature only. Use ReplayGuard.check() as well, so the same
    signed message can't be accepted twice."""
    try:
        sig = base64.b64decode(msg["signature"], validate=True)
        msg_id, signed_at = msg["msg_id"], msg["signed_at"]
        if not isinstance(msg_id, str) or not _MSG_ID.match(msg_id) \
                or not isinstance(signed_at, int) or isinstance(signed_at, bool):
            return False
        data = signed_bytes(msg["from"], msg["to"], msg["body"], msg_id, signed_at)
    except (KeyError, TypeError, ValueError):
        return False
    return public_key.verify(sender_public, data, sig)


class ReplayGuard:
    """Remembers which signed messages one receiver has already accepted.

    check() refuses a message whose timestamp is too old or in the future, or whose
    id was seen before. Ids older than max_age are forgotten (a message that old is
    refused by its timestamp anyway), and at most `limit` ids are kept, so memory
    stays bounded. Call it only after the signature has been verified, so nobody
    can fill the list with ids they made up.

    With `path`, the seen ids are also saved to that JSON file after every accepted
    message ({"seen": {"<msg_id>": <signed_at>, ...}}), and loaded again when a new
    guard is made, so a replay is still refused after a restart. A missing file
    starts empty; an unreadable or corrupted one also starts empty, with a warning
    in `load_warning` (and the log). Writes go to a temp file that then replaces the
    real one, so a crash can't leave a half-written file.
    """

    def __init__(self, max_age: int = SIG_MAX_AGE, max_skew: int = SIG_MAX_CLOCK_SKEW,
                 limit: int = SEEN_IDS_LIMIT, clock=time.time,
                 path: str | os.PathLike | None = None):
        self.max_age, self.max_skew, self.limit = max_age, max_skew, limit
        self._clock = clock
        self._seen: OrderedDict[str, int] = OrderedDict()      # msg_id -> signed_at
        self._lock = threading.Lock()
        self.path = Path(path) if path is not None else None
        self.load_warning: str | None = None
        if self.path is not None:
            self._load()

    # ---------------------------------------------------------------- file
    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            seen = data["seen"]
            if not isinstance(seen, dict):
                raise ValueError("'seen' is not an object")
            entries = []
            for msg_id, signed_at in seen.items():
                if not _MSG_ID.match(msg_id) or not isinstance(signed_at, int) \
                        or isinstance(signed_at, bool):
                    raise ValueError(f"bad entry {msg_id!r}")
                entries.append((signed_at, msg_id))
        except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
            self.load_warning = (f"seen-message file {self.path} is unreadable ({exc}); "
                                 f"starting with an empty list")
            log.warning(self.load_warning)
            return
        for signed_at, msg_id in sorted(entries):          # oldest first, like check()
            self._seen[msg_id] = signed_at
        with self._lock:
            self._forget_old(self._clock())
            self._enforce_limit()

    def _save(self) -> None:
        """Write the seen ids atomically. Called with self._lock held."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".seen-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"seen": dict(self._seen)}, fh)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise

    def _enforce_limit(self) -> None:
        while len(self._seen) > self.limit:
            self._seen.popitem(last=False)                     # drop the oldest

    def check(self, msg: dict) -> str | None:
        """None if the message is fresh (and remember it), else "stale" or "replayed"."""
        msg_id, signed_at = msg["msg_id"], msg["signed_at"]
        now = self._clock()
        if signed_at > now + self.max_skew or signed_at < now - self.max_age:
            return "stale"
        with self._lock:
            self._forget_old(now)
            if msg_id in self._seen:
                return "replayed"
            self._seen[msg_id] = signed_at
            self._enforce_limit()
            if self.path is not None:
                try:
                    self._save()
                except OSError as exc:      # still remembered in memory for this run
                    log.warning("could not save %s: %s", self.path, exc)
        return None

    def _forget_old(self, now: float) -> None:
        cutoff = now - self.max_age
        for old_id in [i for i, t in self._seen.items() if t < cutoff]:
            del self._seen[old_id]

 
# ============================================================================
# Client
# ============================================================================
 
class ChatClient:
    def __init__(self, host: str, port: int, expected_fingerprint: str | None = None,
                 timeout: float = 10.0):
        self.host, self.port = host, port
        self.expected_fingerprint = expected_fingerprint
        self.timeout = timeout
        self.channel = None
        self.username = None
        self.token = None
        self.signing_key: RSA.RsaKey | None = None    # set by set_public_key()
        self.session_expired = False                  # the server ended our session
        self.closing = False                          # we are ending the connection
        self._inbox: queue.Queue = queue.Queue()      # chat messages pushed to us
        self._replies: queue.Queue = queue.Queue()    # answers to our requests
        self._request_lock = threading.Lock()         # one request at a time
        self._closed = threading.Event()
 
    def connect(self) -> str:
        """Connect and run the handshake. Returns the server's fingerprint."""
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.channel = client_handshake(sock, self.expected_fingerprint)
        sock.settimeout(None)                         # the reader thread blocks on recv
        threading.Thread(target=self._read_loop, daemon=True).start()
        return self.channel.peer_fingerprint
 
    def _read_loop(self) -> None:
        try:
            while True:
                msg = self.channel.recv()
                if msg["type"] == MSG and "status" not in msg:
                    self._inbox.put(msg)
                elif msg["type"] == ERROR and msg.get("reason") == "session_expired":
                    self.session_expired = True       # the server closes next
                else:
                    self._replies.put(msg)
        except (ProtocolError, OSError):
            self._replies.put(None)                   # wake up anyone waiting
            self._inbox.put(None)
 
    def _request(self, msg_type: str, **fields) -> dict:
        # one request at a time, so each reply is matched to the right request even
        # when several threads use the client (e.g. a key lookup while sending)
        with self._request_lock:
            self.channel.send(msg_type, **fields)
            try:
                reply = self._replies.get(timeout=self.timeout)
            except queue.Empty:
                raise ServerError("no reply from server") from None
        if reply is None:
            raise ConnectionError("session expired, log in again" if self.session_expired
                                  else "connection closed")
        if reply["type"] == ERROR:
            raise ServerError(reply.get("error", "unknown error"))
        return reply
 
    # ---------------------------------------------------------------- API
    def register(self, username: str, password: str) -> None:
        self._request(AUTH, action="register", username=username, password=password)
 
    def login(self, username: str, password: str) -> None:
        reply = self._request(AUTH, action="login", username=username, password=password)
        self.username, self.token = reply["username"], reply["token"]
 
    def logout(self) -> None:
        """Log out. The server then closes the connection, which throws away this
        connection's session keys; connect() again (new handshake) to log in again."""
        self.closing = True
        try:
            self._request(AUTH, action="logout")
        finally:
            self.username = self.token = self.signing_key = None
            self.close()

    def set_public_key(self, signing_key: RSA.RsaKey) -> str:
        """Register signing_key's public half with the server and sign every message
        from now on. Returns the key's fingerprint."""
        reply = self._request(AUTH, action="set_public_key",
                              public_key=public_key.export_public(signing_key).decode("ascii"))
        self.signing_key = signing_key
        return reply["fingerprint"]

    def get_public_key(self, username: str) -> tuple[RSA.RsaKey, str]:
        """A user's public key as registered on the server, and its fingerprint.
        The fingerprint is computed here, not taken from the server's reply."""
        reply = self._request(KEY, token=self.token, username=username)
        try:
            key = public_key.import_public(reply["public_key"].encode("ascii"))
        except (KeyError, AttributeError, ValueError, IndexError, TypeError):
            raise ServerError("server sent an invalid public key") from None
        if key.has_private():
            raise ServerError("server sent an invalid public key")
        return key, key_fingerprint(key)

    def change_password(self, old_password: str, new_password: str) -> None:
        """Change the password on the server. Older tokens stop working; this
        connection gets a new one. (Re-encrypt your private key file too.)"""
        reply = self._request(AUTH, action="change_password",
                              old_password=old_password, new_password=new_password)
        self.token = reply["token"]
 
    def send_message(self, to: str, body: str, signing_key: RSA.RsaKey | None = None) -> int:
        """Send a chat message, signed with signing_key or else the key given to
        set_public_key(). Returns the id the server stored it under."""
        fields = {"token": self.token, "to": to, "body": body}
        key = signing_key if signing_key is not None else self.signing_key
        if key is not None:
            fields.update(sign_message(key, self.username, to, body))
        return self._request(MSG, **fields)["id"]
 
    def ping(self) -> None:
        """Tell the server this session is still in use (it sends no reply)."""
        self.channel.send(PING)

    def start_keepalive(self, interval: float = KEEPALIVE_INTERVAL) -> None:
        """PING every `interval` seconds in the background until close()."""
        def loop():
            while not self._closed.wait(interval):
                try:
                    self.ping()
                except OSError:
                    return                            # connection is gone
        threading.Thread(target=loop, daemon=True).start()

    def receive(self, timeout: float | None = None) -> dict | None:
        """Next incoming chat message, or None on timeout / closed connection."""
        try:
            return self._inbox.get(timeout=timeout)
        except queue.Empty:
            return None
 
    def close(self) -> None:
        self.closing = True
        self._closed.set()                            # stops the keep-alive thread
        if self.channel:
            self.channel.close()
 
 
# ============================================================================
# Command line
# ============================================================================
 
def load_signing_key(keys: KeyManager, username: str, password: str) -> RSA.RsaKey:
    """The user's RSA key from data/keys/users/, made on first use. The private key
    file is encrypted with the login password."""
    if keys.has_keys(username):
        return keys.load_private_key(username, password)
    return keys.create_keys(username, password)


def check_incoming(client: ChatClient, guard: ReplayGuard, msg: dict) -> str:
    """'verified', 'invalid', 'replayed', 'stale', 'unsigned' or 'no-key', using the
    sender's public key from the server."""
    if not msg.get("signature"):
        return "unsigned"
    try:
        sender_key, _ = client.get_public_key(msg["from"])
    except (ServerError, ConnectionError, OSError):
        return "no-key"
    if msg.get("to") != client.username or not verify_message(sender_key, msg):
        return "invalid"
    return guard.check(msg) or "verified"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Secure chat client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--fingerprint", help="expected server fingerprint (pinning)")
    parser.add_argument("--data-dir", default=str(DEFAULT_DATA_DIR),
                        help="where your signing key and seen-message list are kept")
    args = parser.parse_args(argv)
    data_dir = Path(args.data_dir)

    client = ChatClient(args.host, args.port, args.fingerprint)
    try:
        fp = client.connect()
    except (ProtocolError, OSError) as exc:
        print(f"could not connect to {args.host}:{args.port}: {exc}")
        raise SystemExit(1) from None
    try:
        client.start_keepalive()
        print(f"Connected. Server fingerprint: {fp}")
        username = input("Username: ").strip()
        password = getpass.getpass("Password: ")
        if input("Register a new account? [y/N] ").strip().lower() == "y":
            client.register(username, password)
        client.login(username, password)
        # the password is now known to be right, so it can unlock (or create) the key
        key = load_signing_key(KeyManager(data_dir / "keys" / "users"),
                               client.username, password)
        key_fp = client.set_public_key(key)
    except (ServerError, ConnectionError, KeyManagerError) as exc:   # e.g. wrong password
        print(f"error: {exc}")
        client.close()
        raise SystemExit(1) from None
    except (EOFError, KeyboardInterrupt):               # input ended: just quit
        client.close()
        return
    guard = ReplayGuard(path=data_dir / "seen" / f"{client.username}.json")
    print(f"Logged in. Your signing key: {key_fp}")
    print("Type  recipient: message   (empty line to quit)")

    marks = {"verified": "signature verified", "invalid": "INVALID SIGNATURE",
             "replayed": "REPLAYED MESSAGE", "stale": "SIGNATURE TOO OLD",
             "unsigned": "unsigned", "no-key": "sender key unknown"}

    def show_incoming():
        while (msg := client.receive()) is not None:
            status = check_incoming(client, guard, msg)
            print(f"\n[{msg['from']}] {msg['body']}   ({marks[status]})")
        if client.session_expired:
            print("\nyour session expired, log in again")

    threading.Thread(target=show_incoming, daemon=True).start()
    try:
        while line := input():
            to, sep, body = line.partition(":")
            if not sep or not to.strip() or not body.strip():
                print("format:  recipient: message")
                continue
            try:
                client.send_message(to.strip(), body.strip())
            except ServerError as exc:
                print(f"error: {exc}")
            except ConnectionError as exc:
                print(f"connection closed by the server ({exc})")
                break
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        client.close()
 
 
if __name__ == "__main__":
    main()
 