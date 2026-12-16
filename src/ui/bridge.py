"""Local web bridge: lets a browser page use the secure chat through ChatClient.

A browser can't speak our RSA + AES-GCM TCP protocol, so all the crypto stays in
Python. Each user runs their own bridge on 127.0.0.1; the page talks to it with
plain JSON over HTTP, and live events come back over Server-Sent Events (SSE).

    browser page  --HTTP/SSE, localhost only-->  bridge (this file)
                                                    |  ChatClient
                                                    v
                                     encrypted TCP (secure-chat-v2)  -->  ChatServer

What the page never sees:
- the session token (ChatClient keeps it and adds it to every MSG itself),
- the AES session keys, the user's RSA private key, or any frame's plaintext.
The page only gets what it shows: names, message text, fingerprints, sizes.

Other protections:
- Binds to 127.0.0.1 only.
- Host header must be 127.0.0.1:<port> or localhost:<port> (stops DNS rebinding).
- POSTs need JSON, the X-Bridge header and (if sent) a same-origin Origin, so
  another website can't drive the bridge from the user's browser (CSRF).
- Strict Content-Security-Policy; the page builds all text with textContent.

Message signatures: on login the bridge loads (or creates) the user's RSA key pair
with KeyManager in data/keys/users/, protected by the login password, and registers
the public half with the server. Outgoing messages are signed (the server checks the
signature before storing). Incoming ones are checked again here, against the
sender's public key fetched FROM THE SERVER. The first key seen for each contact is
pinned in data/contacts/<username>.json (trust on first use, like the server's
key); if the server later hands out a different key for that contact, the message is
flagged "key-changed". This is server-vouched keys plus pinning, not a full PKI:
compare a contact's fingerprint with them in person to be sure.
A ReplayGuard per logged-in user refuses a signed message that was already received
or whose timestamp is too old. Its list of seen message ids is saved in
data/seen/<username>.json, so a replay is still refused after the bridge restarts.

Logging out ends the connection (the server closes it), so its AES session keys are
gone; the bridge then reconnects with a fresh handshake, ready for the next login.
Changing the password changes it on the server and re-encrypts the local private
key file with the new password, so the signing key keeps working.

Run it:   python app.py ui --port 8001         (from the repo root)
"""
import json
import queue
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from authentication import password_problems
from authentication.auth_service import USERNAME_RULE
from crypto import block_cipher
from keys.key_manager import KeyManager, KeyManagerError
from net.client import ChatClient, ReplayGuard, ServerError, verify_message
from net.protocol import PROTOCOL_VERSION, ProtocolError

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = REPO_ROOT / "data"
STATIC_DIR = Path(__file__).resolve().parent / "static"

MAX_REQUEST_BYTES = 64 * 1024
MAX_LOG_ENTRIES = 60
MAX_CONTACT_CHARS = 64
SSE_KEEPALIVE_SECONDS = 15
COUNTER_BYTES = 8           # see net/protocol.py FrameCipher


class BridgeError(Exception):
    """A request the bridge refuses; the message is shown to the user."""


# ============================================================================
# Frame meter: records sizes for the security panel, never the plaintext
# ============================================================================

class MeteredCipher:
    """Wraps a FrameCipher and reports each sealed/opened frame to a callback."""

    def __init__(self, inner, on_frame):
        self._inner = inner
        self._on_frame = on_frame

    def seal(self, plaintext: bytes) -> bytes:
        sealed = self._inner.seal(plaintext)
        self._on_frame("sent", plaintext, sealed)
        return sealed

    def open(self, payload: bytes) -> bytes:
        plaintext = self._inner.open(payload)
        self._on_frame("received", plaintext, payload)
        return plaintext

    def __getattr__(self, name):            # send_counter, recv_counter, ...
        return getattr(self._inner, name)


def describe_frame(plaintext: bytes) -> str:
    """A safe label for a frame, e.g. 'AUTH login' or 'MSG stored'. Never field values
    like the password, token or body."""
    try:
        msg = json.loads(plaintext)
    except ValueError:
        return "?"
    label = str(msg.get("type", "?"))
    extra = msg.get("action") or msg.get("status")
    if label == "MSG" and not extra:
        extra = "chat"
    if extra in ("register", "login", "logout", "ok", "stored", "chat"):
        label += f" {extra}"
    return label


# ============================================================================
# Pinned server fingerprints
# ============================================================================

class PinFile:
    """name -> pinned fingerprint, in a small JSON file."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text("utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def get_pin(self, name: str) -> str | None:
        with self._lock:
            return self._load().get(name)

    def set_pin(self, name: str, fingerprint: str | None) -> None:
        with self._lock:
            data = self._load()
            if fingerprint is None:
                data.pop(name, None)
            else:
                data[name] = fingerprint
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), "utf-8")
            tmp.replace(self.path)


class KnownServers(PinFile):
    """host:port -> pinned server fingerprint."""

    def get(self, host: str, port: int) -> str | None:
        return self.get_pin(f"{host}:{port}")

    def set(self, host: str, port: int, fingerprint: str | None) -> None:
        self.set_pin(f"{host}:{port}", fingerprint)


# ============================================================================
# The bridge itself (no HTTP here, so it is easy to test)
# ============================================================================

class ChatBridge:
    def __init__(self, data_dir: str | Path = DEFAULT_DATA_DIR,
                 default_host: str = "127.0.0.1", default_port: int = 5000,
                 client_factory=ChatClient):
        data_dir = Path(data_dir)
        self.default_host, self.default_port = default_host, default_port
        self.known = KnownServers(data_dir / "known_servers.json")
        self.user_keys = KeyManager(data_dir / "keys" / "users")
        self._client_factory = client_factory
        self._lock = threading.RLock()          # one request to the server at a time
        self._stats_lock = threading.Lock()
        self._subscribers: list[queue.Queue] = []
        self._subs_lock = threading.Lock()
        # receiver username -> ids of signed messages already accepted. Kept across
        # logins and reconnects, and saved in data/seen/<username>.json, so neither
        # logging in again nor restarting the bridge reopens replays.
        self._seen_dir = data_dir / "seen"
        self._replay_guards: dict[str, ReplayGuard] = {}
        self._contacts_dir = data_dir / "contacts"         # pinned contact keys
        self._reset_connection()

    def _reset_connection(self, keep_log: bool = False) -> None:
        self.client: ChatClient | None = None
        self.host = self.port = None
        self.fingerprint = None
        self.pin_status = None                  # "pinned" | "new" | None
        self._signing_key = None
        self.signing_status = None
        self.contacts: list[str] = []
        self.conversations: dict[str, list[dict]] = {}
        self.security = {"handshake": False, "connected_at": None,
                         "frames_sent": 0, "frames_received": 0,
                         "last_sent": None, "last_received": None}
        self._key_cache: dict[str, tuple] = {}  # contact -> (public key, fingerprint)
        if not keep_log:
            self.log: list[dict] = []

    # ---------------------------------------------------------------- events
    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=500)
        with self._subs_lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._subs_lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def close_subscribers(self) -> None:
        with self._subs_lock:
            for q in self._subscribers:
                q.put(None)
            self._subscribers.clear()

    def _emit(self, event: str, data: dict) -> None:
        with self._subs_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                pass                            # a stalled tab just misses events

    def _note(self, text: str, kind: str = "info") -> None:
        entry = {"t": time.time(), "kind": kind, "text": text}
        with self._stats_lock:
            self.log.append(entry)
            del self.log[:-MAX_LOG_ENTRIES]
        self._emit("log", entry)

    # ---------------------------------------------------------------- snapshots
    @property
    def username(self) -> str | None:
        return self.client.username if self.client else None

    def security_snapshot(self) -> dict:
        with self._stats_lock:
            sec = dict(self.security)
        sec.update(protocol=PROTOCOL_VERSION,
                   key_exchange="RSA-2048 OAEP (SHA-256), context as OAEP label",
                   frame_cipher="AES-256-GCM, one key per direction (HKDF over the "
                                "handshake transcript)",
                   replay_protection="8-byte frame counter in the AAD",
                   token_location="kept by the bridge, never sent to this page")
        return sec

    def state(self) -> dict:
        with self._stats_lock:
            log = list(self.log)
            contacts = list(self.contacts)
            conversations = {k: list(v) for k, v in self.conversations.items()}
        connected = self.client is not None
        user = None
        if self.username:
            user = {"username": self.username, "signing": self.signing_status}
        return {
            "connected": connected,
            "defaults": {"host": self.default_host, "port": self.default_port},
            "server": {"host": self.host, "port": self.port,
                       "fingerprint": self.fingerprint, "pin_status": self.pin_status,
                       } if connected else None,
            "user": user,
            "contacts": contacts,
            "conversations": conversations,
            "security": self.security_snapshot(),
            "log": log,
        }

    def _emit_state(self) -> None:
        self._emit("state", self.state())

    # ---------------------------------------------------------------- frames
    def _on_frame(self, direction: str, plaintext: bytes, payload: bytes) -> None:
        overhead = COUNTER_BYTES + block_cipher.NONCE_BYTES + block_cipher.TAG_BYTES
        info = {
            "kind": describe_frame(plaintext),
            "plaintext_bytes": len(plaintext),
            "ciphertext_bytes": len(payload),       # what goes on the wire (+4 length bytes)
            "overhead_bytes": overhead,
            "hex_preview": payload[:24].hex(" "),
            "at": time.time(),
        }
        with self._stats_lock:
            key = "frames_sent" if direction == "sent" else "frames_received"
            self.security[key] += 1
            info["counter"] = self.security[key] - 1
            if info["kind"] != "PING":              # keep-alives don't replace the
                self.security["last_" + direction] = info   # frame shown in the panel
        self._emit("security", self.security_snapshot())

    # ---------------------------------------------------------------- connect
    def connect(self, host: str | None = None, port: int | None = None,
                expected_fingerprint: str | None = None, keep_log: bool = False) -> dict:
        host = (host or self.default_host).strip()
        try:
            port = int(port or self.default_port)
        except (TypeError, ValueError):
            raise BridgeError("port must be a number") from None
        if not 0 < port < 65536:
            raise BridgeError("port must be 1-65535")
        with self._lock:
            self.disconnect(emit=False, keep_log=keep_log)
            pinned = self.known.get(host, port)
            client = self._client_factory(host, port,
                                          expected_fingerprint=pinned or expected_fingerprint)
            try:
                fp = client.connect()
            except ProtocolError as exc:
                text = str(exc)
                if pinned and "changed" in text:
                    self._note(f"Server key does NOT match the pinned fingerprint. "
                               f"Refused to connect. ({text})", "danger")
                    raise BridgeError("The server's key changed since you pinned it. "
                                      "This could be an attack, so the connection was "
                                      "refused.") from None
                raise BridgeError(f"handshake failed: {text}") from None
            except OSError as exc:
                raise BridgeError(f"could not reach {host}:{port} ({exc.strerror or exc})") \
                    from None
            client.channel._cipher = MeteredCipher(client.channel._cipher, self._on_frame)
            self.client, self.host, self.port, self.fingerprint = client, host, port, fp
            self.pin_status = "pinned" if pinned else "new"
            with self._stats_lock:
                self.security.update(handshake=True, connected_at=time.time(),
                                     frames_sent=client.channel._cipher.send_counter,
                                     frames_received=client.channel._cipher.recv_counter)
            self._note(f"Handshake complete with {host}:{port}. Session key sent wrapped "
                       f"with RSA-OAEP; AES-256-GCM session is active.", "ok")
            self._note(f"Server fingerprint {fp} "
                       + ("matches your pinned value." if pinned
                          else "is new (trust on first use). Compare it, then pin it."),
                       "ok" if pinned else "warn")
            threading.Thread(target=self._inbox_loop, args=(client,), daemon=True).start()
            client.start_keepalive()            # PING so the server keeps the session open
        self._emit_state()
        return self.state()

    def pin(self) -> dict:
        with self._lock:
            if not self.client:
                raise BridgeError("not connected")
            self.known.set(self.host, self.port, self.fingerprint)
            self.pin_status = "pinned"
        self._note(f"Pinned {self.fingerprint} for {self.host}:{self.port}. Future "
                   f"connections must present this key.", "ok")
        self._emit_state()
        return self.state()

    def forget_pin(self, host: str | None = None, port: int | None = None) -> dict:
        host = (host or self.host or self.default_host).strip()
        try:
            port = int(port or self.port or self.default_port)
        except (TypeError, ValueError):
            raise BridgeError("port must be a number") from None
        self.known.set(host, port, None)
        if self.client and (host, port) == (self.host, self.port):
            self.pin_status = "new"
        self._note(f"Forgot the pinned fingerprint for {host}:{port}.", "warn")
        self._emit_state()
        return self.state()

    def pinned_for(self, host: str | None, port) -> str | None:
        try:
            return self.known.get((host or self.default_host).strip(),
                                  int(port or self.default_port))
        except (TypeError, ValueError):
            return None

    def disconnect(self, emit: bool = True, keep_log: bool = False) -> None:
        with self._lock:
            client = self.client
            self._reset_connection(keep_log)
            if client:
                client.close()
        if emit and client:
            self._emit_state()

    def _reconnect(self) -> bool:
        """New connection (new handshake, new session keys) to the same server, which
        must present the same key. True if it worked; else the bridge is disconnected."""
        host, port, fp = self.host, self.port, self.fingerprint
        try:
            self.connect(host, port, expected_fingerprint=fp, keep_log=True)
            return True
        except BridgeError as exc:
            with self._lock:
                self._reset_connection(keep_log=True)
            self._note(f"Could not reconnect: {exc}", "danger")
            return False

    def _inbox_loop(self, client: ChatClient) -> None:
        while (msg := client.receive()) is not None:
            self._add_incoming(msg)
        if self.client is not client or client.closing:
            return                              # we closed it ourselves (logout, ...)
        if client.session_expired:
            self._note("Your session expired, so the server closed the connection. "
                       "Reconnecting with fresh session keys; log in again.", "warn")
            self._reconnect()
        else:
            with self._lock:
                self._reset_connection(keep_log=True)
            self._note("Connection to the server was lost.", "danger")
        self._emit_state()

    # ---------------------------------------------------------------- account
    def _require_client(self) -> ChatClient:
        if not self.client:
            raise BridgeError("not connected to a server")
        return self.client

    def _call(self, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ServerError as exc:
            raise BridgeError(str(exc)) from None
        except (ConnectionError, OSError, ProtocolError):
            raise BridgeError("connection to the server was lost") from None

    def password_check(self, username: str, password: str) -> list[str]:
        return password_problems(password or "", (username or "").strip() or None)

    def register(self, username: str, password: str) -> dict:
        if not isinstance(username, str) or not isinstance(password, str):
            raise BridgeError("username and password are required")
        with self._lock:
            self._call(self._require_client().register, username, password)
        self._note(f"Registered account '{username.strip()}' (password sent only inside "
                   f"the encrypted channel; server stores a PBKDF2 hash).", "ok")
        return self.state()

    def login(self, username: str, password: str) -> dict:
        if not isinstance(username, str) or not isinstance(password, str):
            raise BridgeError("username and password are required")
        with self._lock:
            if self._require_client().username:
                self.logout()                         # new connection for a new login
            client = self._require_client()
            self._call(client.login, username, password)
            self._load_signing_key(client.username, password)
            if self._signing_key is not None:
                self._call(client.set_public_key, self._signing_key)
            self._replay_guard(client.username)       # load the saved ids now
        self._note(f"Logged in as {client.username}. Session token received and kept "
                   f"by the bridge.", "ok")
        self._emit_state()
        return self.state()

    def _load_signing_key(self, username: str, password: str) -> None:
        self._signing_key, status = None, {"enabled": False, "fingerprint": None}
        try:
            if self.user_keys.has_keys(username):
                self._signing_key = self.user_keys.load_private_key(username, password)
                created = False
            else:
                self._signing_key = self.user_keys.create_keys(username, password)
                created = True
            status = {"enabled": True, "fingerprint": self.user_keys.fingerprint(username)}
            self._note(("Created" if created else "Unlocked")
                       + f" your RSA signing key ({status['fingerprint']}) and registered "
                         f"its public key with the server. Messages you send are signed "
                         f"with RSA-PSS.", "ok")
        except KeyManagerError as exc:
            status["reason"] = str(exc)
            self._note(f"Message signing is off, so the server will refuse your "
                       f"messages: {exc}", "warn")
        self.signing_status = status

    def logout(self) -> dict:
        with self._lock:
            client = self._require_client()
            if client.username:
                try:
                    self._call(client.logout)
                except BridgeError:
                    pass                        # connection already gone: still log out
            self._signing_key = None
            self.signing_status = None
            self.contacts, self.conversations = [], {}
            self._note("Logged out. The server revoked the session token and closed the "
                       "connection, so its AES session keys are gone.", "info")
            if self._reconnect():
                self._note("Opened a new connection with a fresh handshake and new "
                           "session keys, ready for the next login.", "ok")
        self._emit_state()
        return self.state()

    def change_password(self, old_password: str, new_password: str) -> dict:
        if not isinstance(old_password, str) or not isinstance(new_password, str):
            raise BridgeError("current and new password are required")
        with self._lock:
            client = self._require_client()
            if not client.username:
                raise BridgeError("log in first")
            username = client.username
            self._call(client.change_password, old_password, new_password)
            self._note("Password changed on the server. Every older session token of "
                       "yours stopped working; this session got a new one.", "ok")
            try:
                if self.user_keys.has_keys(username):
                    self.user_keys.change_password(username, old_password, new_password)
                    self._note("Your private signing key file was re-encrypted with the "
                               "new password, so it keeps working.", "ok")
            except KeyManagerError as exc:
                self._note(f"Could not re-encrypt your signing key file: {exc}", "warn")
        self._emit_state()
        return self.state()

    # ---------------------------------------------------------------- chat
    def add_contact(self, name: str) -> dict:
        name = name.strip() if isinstance(name, str) else ""
        if not name or len(name) > MAX_CONTACT_CHARS:
            raise BridgeError(f"contact name must be 1-{MAX_CONTACT_CHARS} characters")
        if name == self.username:
            raise BridgeError("that's you")
        self._ensure_contact(name)
        if self.client and self.client.username:
            try:
                _, fp = self._contact_key(name, refresh=True)
                self._note(f"{name}'s public key from the server: {fp}. Compare it with "
                           f"{name} to be sure it is really theirs.", "info")
            except (BridgeError, ServerError, ConnectionError, OSError, ProtocolError):
                self._note(f"{name} has no public key on the server yet, so their "
                           f"messages can't be checked.", "warn")
        self._emit_state()
        return self.state()

    def _ensure_contact(self, name: str) -> None:
        with self._stats_lock:
            if name not in self.contacts:
                self.contacts.append(name)
                self.conversations.setdefault(name, [])

    def send(self, to: str, body: str) -> dict:
        if not isinstance(to, str) or not to.strip():
            raise BridgeError("choose a contact first")
        if not isinstance(body, str) or not body.strip():
            raise BridgeError("message is empty")
        to = to.strip()
        with self._lock:
            client = self._require_client()
            if not client.username:
                raise BridgeError("log in first")
            msg_id = self._call(client.send_message, to, body, signing_key=self._signing_key)
            msg = {"id": msg_id, "from": client.username, "to": to, "body": body,
                   "sent_at": time.time(), "outgoing": True,
                   "signature": "signed" if self._signing_key else "unsigned"}
        self._ensure_contact(to)
        with self._stats_lock:
            self.conversations[to].append(msg)
        self._emit("message", msg)
        return msg

    def _contact_key(self, name: str, refresh: bool = False) -> tuple:
        """(public key, fingerprint) of a contact, from the server. Pins the first
        fingerprint seen for that contact; raises BridgeError("key-changed") if the
        server later gives a different one."""
        client = self._require_client()
        if refresh or name not in self._key_cache:
            self._key_cache[name] = client.get_public_key(name)
        key, fp = self._key_cache[name]
        pins = PinFile(self._contacts_dir / f"{client.username}.json")
        pinned = pins.get_pin(name)
        if pinned is None:
            pins.set_pin(name, fp)
        elif pinned != fp:
            raise BridgeError("key-changed")
        return key, fp

    def verify(self, msg: dict) -> str:
        """'verified', 'invalid', 'replayed', 'stale', 'unsigned', 'no-key' or
        'key-changed'."""
        if not msg.get("signature"):
            return "unsigned"
        sender = msg.get("from")
        try:
            sender_key, _ = self._contact_key(sender)
            if not verify_message(sender_key, msg):     # maybe a new key: ask again
                sender_key, _ = self._contact_key(sender, refresh=True)
        except BridgeError as exc:
            return "key-changed" if str(exc) == "key-changed" else "no-key"
        except (ServerError, ConnectionError, OSError, ProtocolError, TypeError):
            return "no-key"
        if not verify_message(sender_key, msg):
            return "invalid"
        receiver = msg.get("to") if isinstance(msg.get("to"), str) else ""
        return self._replay_guard(receiver).check(msg) or "verified"   # or replayed/stale

    def _replay_guard(self, username: str) -> ReplayGuard:
        """The user's guard, loaded from data/seen/<username>.json on first use."""
        guard = self._replay_guards.get(username)
        if guard is None:
            # usernames follow the register rule; anything else stays in memory only
            path = (self._seen_dir / f"{username}.json"
                    if USERNAME_RULE.fullmatch(username) else None)
            guard = self._replay_guards[username] = ReplayGuard(path=path)
            if guard.load_warning:
                self._note(f"Could not read the list of messages already received "
                           f"({guard.load_warning}). Replays sent before now may not "
                           f"be caught.", "warn")
        return guard

    def _add_incoming(self, raw: dict) -> None:
        sender = raw.get("from")
        if not isinstance(sender, str) or not isinstance(raw.get("body"), str):
            return
        me = self.client.username if self.client else None
        # the signature covers the recipient: a copy meant for someone else is refused
        status = self.verify(raw) if raw.get("to") == me else "invalid"
        msg = {"id": raw.get("id"), "from": sender, "to": raw.get("to"),
               "body": raw["body"], "sent_at": raw.get("sent_at") or time.time(),
               "outgoing": False, "signature": status}
        if status == "verified" and sender in self._key_cache:
            msg["sender_fingerprint"] = self._key_cache[sender][1]
        self._ensure_contact(sender)
        with self._stats_lock:
            self.conversations[sender].append(msg)
        if status == "invalid":
            self._note(f"Message from {sender} has an INVALID signature.", "danger")
        elif status == "replayed":
            self._note(f"Message from {sender} was already received once: this copy "
                       f"is a REPLAY.", "danger")
        elif status == "key-changed":
            self._note(f"The server now gives a DIFFERENT public key for {sender} than "
                       f"the one you pinned. The message was not trusted. Check with "
                       f"{sender} before trusting the new key.", "danger")
        elif status == "stale":
            self._note(f"Message from {sender} has a signature that is too old (or "
                       f"from the future): it may be a replay.", "danger")
        self._emit("message", msg)


# ============================================================================
# HTTP layer
# ============================================================================

STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class BridgeHandler(BaseHTTPRequestHandler):
    server: "BridgeServer"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):          # keep the console quiet
        pass

    # ---------------------------------------------------------------- checks
    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in self._allowed_hosts()

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in self._allowed_hosts()}

    # ---------------------------------------------------------------- responses
    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data) -> None:
        self._send(status, json.dumps(data).encode("utf-8"), "application/json")

    def _error(self, status: int, text: str) -> None:
        self.close_connection = True            # any unread request body is dropped
        self._json(status, {"error": text})

    # ---------------------------------------------------------------- GET
    def do_GET(self):
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "bad Host header")
        path = self.path.split("?", 1)[0]
        bridge = self.server.bridge
        if path == "/api/state":
            return self._json(200, bridge.state())
        if path == "/api/events":
            return self._events()
        if path == "/":
            path = "/index.html"
        name = path.lstrip("/")
        if name.startswith("static/"):
            name = name[len("static/"):]
        file = (STATIC_DIR / name).resolve()
        if (STATIC_DIR.resolve() not in file.parents or not file.is_file()
                or file.suffix not in STATIC_TYPES):
            return self._error(HTTPStatus.NOT_FOUND, "not found")
        self._send(200, file.read_bytes(), STATIC_TYPES[file.suffix])

    def _events(self) -> None:
        bridge = self.server.bridge
        q = bridge.subscribe()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self._write_event("state", bridge.state())
            while not self.server.stopping:
                try:
                    item = q.get(timeout=SSE_KEEPALIVE_SECONDS)
                except queue.Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                if item is None:
                    break
                self._write_event(*item)
        except OSError:
            pass                                # tab closed
        finally:
            bridge.unsubscribe(q)
            self.close_connection = True

    def _write_event(self, event: str, data) -> None:
        payload = json.dumps(data)
        self.wfile.write(f"event: {event}\ndata: {payload}\n\n".encode("utf-8"))
        self.wfile.flush()

    # ---------------------------------------------------------------- POST
    ROUTES = {
        "/api/connect": lambda b, d: b.connect(d.get("host"), d.get("port")),
        "/api/pin": lambda b, d: b.pin(),
        "/api/forget-pin": lambda b, d: b.forget_pin(d.get("host"), d.get("port")),
        "/api/pinned": lambda b, d: {"fingerprint": b.pinned_for(d.get("host"),
                                                                  d.get("port"))},
        "/api/disconnect": lambda b, d: (b.disconnect(), b.state())[1],
        "/api/password-check": lambda b, d: {
            "problems": b.password_check(d.get("username"), d.get("password"))},
        "/api/register": lambda b, d: b.register(d.get("username"), d.get("password")),
        "/api/login": lambda b, d: b.login(d.get("username"), d.get("password")),
        "/api/logout": lambda b, d: b.logout(),
        "/api/change-password": lambda b, d: b.change_password(d.get("old_password"),
                                                               d.get("new_password")),
        "/api/contacts": lambda b, d: b.add_contact(d.get("name")),
        "/api/send": lambda b, d: b.send(d.get("to"), d.get("body")),
    }

    def do_POST(self):
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "bad Host header")
        if not self._origin_ok() or self.headers.get("X-Bridge") != "1":
            return self._error(HTTPStatus.FORBIDDEN, "cross-site request refused")
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "JSON only")
        route = self.ROUTES.get(self.path)
        if route is None:
            return self._error(HTTPStatus.NOT_FOUND, "not found")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_REQUEST_BYTES:
            return self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return self._error(HTTPStatus.BAD_REQUEST, "bad JSON")
        try:
            result = route(self.server.bridge, data)
        except BridgeError as exc:
            return self._error(HTTPStatus.BAD_REQUEST, str(exc))
        self._json(200, result)


class BridgeServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, bridge: ChatBridge, port: int = 8001):
        self.bridge = bridge
        self.stopping = False
        super().__init__(("127.0.0.1", port), BridgeHandler)   # localhost only

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/"

    def stop(self) -> None:
        self.stopping = True
        self.bridge.close_subscribers()
        self.shutdown()
        self.server_close()
        self.bridge.disconnect(emit=False)


def run(port: int = 8001, server_host: str = "127.0.0.1", server_port: int = 5000,
        open_browser: bool = True, data_dir: str | Path = DEFAULT_DATA_DIR) -> None:
    bridge = ChatBridge(data_dir, server_host, server_port)
    httpd = BridgeServer(bridge, port)
    print(f"Secure chat UI on {httpd.url}  (localhost only, Ctrl+C to stop)")
    print(f"Chat server default: {server_host}:{server_port}")
    if open_browser:
        import webbrowser
        threading.Timer(0.5, webbrowser.open, args=(httpd.url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.stop()
