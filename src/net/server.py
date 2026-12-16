"""Threaded chat server: handshake -> login -> chat, one thread per client.
 
For each connection:
    1. Handshake (secure_channel.server_handshake). From here on everything is encrypted.
    2. AUTH messages, handled by AuthService:
           {"type": "AUTH", "action": "register", "username": ..., "password": ...}
           {"type": "AUTH", "action": "login",    "username": ..., "password": ...}
              -> {"type": "AUTH", "status": "ok", "token": ..., "username": ...}
           {"type": "AUTH", "action": "logout"}
              -> ok, then the server CLOSES the connection, so the session keys are
                 thrown away. The next login needs a new handshake with fresh keys.
       After login:
           {"type": "AUTH", "action": "set_public_key", "public_key": "<PEM>"}
              registers the user's RSA public key for message signatures
           {"type": "AUTH", "action": "change_password", "old_password": ...,
            "new_password": ...}
              -> {"type": "AUTH", "status": "ok", "token": <new token>}
                 every older token of this user stops working
    3. KEY requests, only after login:
           {"type": "KEY", "token": ..., "username": "bob"}
              -> {"type": "KEY", "username": "bob", "public_key": ..., "fingerprint": ...}
       so clients get each other's public keys from the server (server-vouched keys).
    4. MSG messages, only after login:
           {"type": "MSG", "token": ..., "to": "bob", "body": "hi",
            "signature": ..., "msg_id": ..., "signed_at": ...}   (see net/client.py)
              -> {"type": "MSG", "status": "stored", "id": 7}
       The token is checked on every message and must belong to the user who logged
       in on this connection. The sender is ALWAYS that user: a message that tries
       to set its own "from" is refused.
       The server VERIFIES the RSA-PSS signature with the sender's registered public
       key, checks that signed_at is within 5 minutes of its own clock and that the
       msg_id is new for this sender, and refuses the message otherwise. With
       require_signatures=True (the default) unsigned messages are refused too.
    5. Each message is saved encrypted (storage.MessageStore), then pushed to the
       recipient if they are online and their session is still valid:
           {"type": "MSG", "id": 7, "from": "alice", "to": "bob", "body": "hi",
            "sent_at": ..., "signature": ...}
       Messages for offline users are delivered the next time they log in.
 
Any tampered, replayed or reordered frame ends the connection (the counters can't
resynchronise after that).

Session expiry: the token of a logged-in connection is checked again on every frame
it sends (PINGs included) and before every message is pushed to it. Once it has
expired, been revoked or been replaced by a password change, the server sends
{"type": "ERROR", "reason": "session_expired"} and closes the connection; messages
for that user stay stored and are delivered at their next login.

Timeouts (all configurable on ChatServer, so tests can use small values):
    auth_timeout   a connection that is not logged in is closed after this many
                   seconds without a frame (default 30 s), freeing its MAX_CLIENTS slot
    idle_timeout   the same after login (default 10 min). Clients send PING
                   (no reply) every so often to keep an active session open.
    io_timeout     the longest one send, or one half-received frame, may take
                   (default 10 s). A recipient that stops reading is disconnected
                   instead of blocking the thread that is delivering to it.
Delivery never sends while holding the shared lock, so one slow recipient can't
hold up messages to anyone else.
 
Run it:   python -m net.server --port 5000          (from the src/ folder)
"""
import argparse
import getpass
import logging
import os
import secrets
import select
import socket
import sqlite3
import threading
 
import time

from Crypto.PublicKey import RSA
 
from authentication import AuthError, AuthService
from crypto import public_key
from keys.key_exchange import fingerprint as key_fingerprint
from storage.message_store import DuplicateMessageId, MessageStore, MessageStoreError

from .client import SIG_MAX_CLOCK_SKEW, verify_message
from .protocol import AUTH, ERROR, KEY, MSG, PING, ProtocolError
from .secure_channel import SecureChannel, server_handshake
 
log = logging.getLogger("net.server")
 
MAX_BODY_CHARS = 16 * 1024
MAX_SIGNATURE_CHARS = 1024
MAX_PUBLIC_KEY_CHARS = 4096
MIN_USER_KEY_BITS = 2048
MAX_CLIENTS = 100
AUTH_TIMEOUT = 30.0                 # seconds without a frame before login
IDLE_TIMEOUT = 10 * 60.0            # seconds without a frame after login
IO_TIMEOUT = 10.0                   # one send / one half-received frame
 
 
class ChatServer:
    def __init__(self, server_key: RSA.RsaKey, auth: AuthService, store: MessageStore,
                 host: str = "127.0.0.1", port: int = 0,
                 auth_timeout: float = AUTH_TIMEOUT, idle_timeout: float = IDLE_TIMEOUT,
                 io_timeout: float = IO_TIMEOUT, max_clients: int = MAX_CLIENTS,
                 require_signatures: bool = True):
        self.require_signatures = require_signatures
        self.auth_timeout, self.idle_timeout = auth_timeout, idle_timeout
        self.io_timeout, self.max_clients = io_timeout, max_clients
        self.server_key = server_key
        self.auth = auth
        self.store = store
        self._listener = socket.create_server((host, port))
        self.address = self._listener.getsockname()[:2]      # real port if port was 0
        self._online: dict[str, dict] = {}                    # username -> session
        self._delivery_lock = threading.RLock()
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()
        self._running = False
        self._accept_thread: threading.Thread | None = None
 
    # ---------------------------------------------------------------- start / stop
    def start(self) -> tuple[str, int]:
        """Start accepting clients in a background thread. Returns (host, port)."""
        self._running = True
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self.address
 
    def serve_forever(self) -> None:
        self._running = True
        self._accept_loop()
 
    def stop(self) -> None:
        self._running = False
        try:                                    # wake the accept() call so it sees _running
            socket.create_connection(self.address, timeout=1).close()
        except OSError:
            pass
        self._listener.close()
        with self._clients_lock:
            for sock in list(self._clients):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()
        if self._accept_thread:
            self._accept_thread.join(timeout=5)
 
    def _accept_loop(self) -> None:
        while self._running:
            try:
                sock, addr = self._listener.accept()
            except OSError:
                break                                   # listener closed by stop()
            if not self._running:
                sock.close()
                break
            with self._clients_lock:
                if len(self._clients) >= self.max_clients:
                    sock.close()
                    continue
                self._clients.add(sock)
            threading.Thread(target=self._handle_client, args=(sock, addr),
                             daemon=True).start()
 
    # ---------------------------------------------------------------- one client
    def _handle_client(self, sock: socket.socket, addr) -> None:
        session = {"user_id": None, "username": None, "token": None, "channel": None}
        try:
            sock.settimeout(self.io_timeout)            # bounds every send and recv
            if not self._wait_for_frame(sock, self.auth_timeout):
                log.info("closing %s: no handshake within %.0f s", addr, self.auth_timeout)
                return
            channel = server_handshake(sock, self.server_key)
            session["channel"] = channel
            log.info("handshake ok with %s", addr)
            while True:
                limit = self.idle_timeout if session["user_id"] else self.auth_timeout
                if not self._wait_for_frame(sock, limit):
                    log.info("closing %s: idle for %.0f s", addr, limit)
                    return
                msg = channel.recv()
                if session["user_id"] and not self._session_valid(session):
                    self._expire(session)               # token expired or replaced
                    return
                try:
                    if msg["type"] == AUTH:
                        if self._handle_auth(session, msg) == "close":
                            return                      # logout: drop this connection
                    elif msg["type"] == MSG:
                        self._handle_msg(session, msg)
                    elif msg["type"] == KEY:
                        self._handle_key(session, msg)
                    elif msg["type"] == PING:
                        pass                            # keep-alive: no reply needed
                    else:
                        channel.send(ERROR, error=f"unexpected {msg['type']} message")
                except (MessageStoreError, sqlite3.Error) as exc:
                    # a storage problem fails this one request, not the connection
                    log.error("storage error for %s: %s", addr, exc)
                    channel.send(ERROR, error="message storage error, try again")
        except ProtocolError as exc:
            log.info("closing %s: %s", addr, exc)
        except OSError:
            pass                                        # connection dropped or timed out
        finally:
            self._go_offline(session)
            with self._clients_lock:
                self._clients.discard(sock)
            sock.close()
 
    @staticmethod
    def _wait_for_frame(sock: socket.socket, timeout: float) -> bool:
        """True once the peer has sent something, False after `timeout` seconds."""
        try:
            readable, _, _ = select.select([sock], [], [], timeout)
        except ValueError:                  # socket already closed (stop() or a drop)
            raise OSError("connection closed") from None
        return bool(readable)

    # ---------------------------------------------------------------- sessions
    def _session_valid(self, session: dict) -> bool:
        """True while the session's token is genuine, unexpired, unrevoked and current."""
        token = session.get("token")
        return bool(token) and self.auth.verify_token(token) == session["user_id"]

    def _expire(self, session: dict) -> None:
        """Tell the client its session is over and close the connection."""
        self._go_offline(session)
        channel = session["channel"]
        try:
            channel.send(ERROR, error="session expired, please log in again",
                         reason="session_expired")
        except OSError:
            pass
        channel.close()

    # ---------------------------------------------------------------- requests
    def _handle_auth(self, session: dict, msg: dict) -> str | None:
        """Handle one AUTH request. Returns "close" when the connection must end."""
        channel = session["channel"]
        action = msg.get("action")
        username, password = msg.get("username"), msg.get("password")
        try:
            if action in ("set_public_key", "change_password") and not session["user_id"]:
                raise AuthError("log in first")
            if action == "register":
                if not isinstance(username, str) or not isinstance(password, str):
                    raise AuthError("username and password are required")
                self.auth.register(username, password)
                channel.send(AUTH, status="ok", action="register")
            elif action == "login":
                if not isinstance(username, str) or not isinstance(password, str):
                    raise AuthError("username and password are required")
                if session["user_id"]:
                    # each login gets its own connection and session keys
                    raise AuthError("already logged in; log out first")
                token = self.auth.login(username, password)
                user_id = self.auth.verify_token(token)
                user = self.auth.store.get_by_id(user_id)
                session.update(user_id=user_id, username=user.username, token=token)
                channel.send(AUTH, status="ok", action="login", token=token,
                             username=user.username)
                self._go_online(session)
            elif action == "logout":
                if session.get("token"):
                    self.auth.logout(session["token"])      # this connection's own token
                self._go_offline(session)
                session.update(user_id=None, username=None, token=None)
                channel.send(AUTH, status="ok", action="logout")
                return "close"          # session keys are discarded with the connection
            elif action == "set_public_key":
                pem = msg.get("public_key")
                key = _parse_user_public_key(pem)
                changed = self.auth.set_public_key(session["user_id"], pem)
                if changed:
                    log.info("public key registered for %s", session["username"])
                channel.send(AUTH, status="ok", action="set_public_key",
                             fingerprint=key_fingerprint(key))
            elif action == "change_password":
                old, new = msg.get("old_password"), msg.get("new_password")
                if not isinstance(old, str) or not isinstance(new, str):
                    raise AuthError("old_password and new_password are required")
                token = self.auth.change_password(session["username"], old, new)
                session["token"] = token        # older tokens (other sessions) now fail
                channel.send(AUTH, status="ok", action="change_password", token=token)
            else:
                channel.send(ERROR, error="unknown AUTH action")
        except AuthError as exc:
            channel.send(ERROR, error=str(exc))
        return None

    def _handle_key(self, session: dict, msg: dict) -> None:
        """Send back the registered public key of the user asked for."""
        channel = session["channel"]
        if session["user_id"] is None or self.auth.verify_token(msg.get("token")) \
                != session["user_id"]:
            channel.send(ERROR, error="not logged in (missing, invalid or someone else's token)")
            return
        username = msg.get("username")
        pem = self.auth.public_key_of(username) if isinstance(username, str) else None
        if pem is None:
            channel.send(ERROR, error=f"no public key registered for {username!r}")
            return
        channel.send(KEY, username=username.strip().lower(), public_key=pem,
                     fingerprint=key_fingerprint(public_key.import_public(pem.encode())))
 
    def _handle_msg(self, session: dict, msg: dict) -> None:
        channel = session["channel"]
        # who is sending? Only the logged-in session, confirmed by a valid token.
        token_user = self.auth.verify_token(msg.get("token"))
        if session["user_id"] is None or token_user != session["user_id"]:
            channel.send(ERROR, error="not logged in (missing, invalid or someone else's token)")
            return
        if "from" in msg:
            channel.send(ERROR, error="'from' is set by the server; do not send it")
            return
        to, body, signature = msg.get("to"), msg.get("body"), msg.get("signature")
        msg_id, signed_at = msg.get("msg_id"), msg.get("signed_at")
        if not isinstance(to, str) or self.auth.store.get(to) is None:
            channel.send(ERROR, error="unknown recipient")
            return
        if not isinstance(body, str) or not body or len(body) > MAX_BODY_CHARS:
            channel.send(ERROR, error=f"body must be 1-{MAX_BODY_CHARS} characters")
            return
        if signature is not None and (not isinstance(signature, str)
                                      or len(signature) > MAX_SIGNATURE_CHARS):
            channel.send(ERROR, error="invalid signature field")
            return
        # kept with the message so the recipient can check the signature and replays
        if msg_id is not None and (not isinstance(msg_id, str) or len(msg_id) > 64):
            channel.send(ERROR, error="invalid msg_id field")
            return
        if signed_at is not None and (not isinstance(signed_at, int)
                                      or isinstance(signed_at, bool)):
            channel.send(ERROR, error="invalid signed_at field")
            return
        if signature is not None or self.require_signatures:
            problem = self._signature_problem(session["username"], to, body, msg)
            if problem:
                channel.send(ERROR, error=problem)
                return

        try:
            stored = self.store.save(session["username"], to, body, signature,
                                     msg_id=msg_id, signed_at=signed_at)
        except DuplicateMessageId:
            channel.send(ERROR, error="this signed message was already sent (same msg_id)")
            return
        channel.send(MSG, status="stored", id=stored["id"])
        self._deliver(stored)
 
    def _signature_problem(self, sender: str, to: str, body: str, msg: dict) -> str | None:
        """Why the message's signature is not acceptable, or None if it is fine."""
        if not msg.get("signature") or msg.get("msg_id") is None or msg.get("signed_at") is None:
            return "messages must be signed (signature, msg_id and signed_at)"
        pem = self.auth.public_key_of(sender)
        if pem is None:
            return "register your public key first (AUTH set_public_key)"
        signed = {"from": sender, "to": to, "body": body, "signature": msg["signature"],
                  "msg_id": msg["msg_id"], "signed_at": msg["signed_at"]}
        if not verify_message(public_key.import_public(pem.encode()), signed):
            return "invalid message signature"
        if abs(msg["signed_at"] - time.time()) > SIG_MAX_CLOCK_SKEW:
            return "message timestamp is too far from the server's clock"
        return None

    # ---------------------------------------------------------------- delivery
    def _deliver(self, stored: dict) -> None:
        with self._delivery_lock:                       # only the lookup is locked
            target = self._online.get(stored["to"])
        if target is None:
            return                                      # delivered at next login
        if not self._session_valid(target):             # recipient's token ran out:
            self._expire(target)                        # stays stored for next login
            return
        self._send_to(target["channel"], stored)

    def _send_to(self, target: SecureChannel, stored: dict) -> bool:
        """Push one stored message. Each message is claimed first, so it is sent once
        even if login and live delivery race; it is released again if the send fails."""
        if not self.store.claim_delivery(stored["id"]):
            return True                                 # someone else already sent it
        try:
            target.send(MSG, **stored)                  # bounded by io_timeout
            return True
        except OSError as exc:
            self.store.release_delivery(stored["id"])   # retried at its next login
            log.info("dropping a recipient that is not reading: %s", exc)
            target.close()                              # ends that client's thread too
            return False

    def _go_online(self, session: dict) -> None:
        """Register the user as online and push anything that arrived while away."""
        with self._delivery_lock:
            self._online[session["username"]] = session
        for stored in self.store.pending_for(session["username"], skip_unreadable=True):
            if not self._send_to(session["channel"], stored):
                break
 
    def _go_offline(self, session: dict) -> None:
        with self._delivery_lock:
            name = session.get("username")
            if name and self._online.get(name) is session:
                del self._online[name]
 
 
def _parse_user_public_key(pem) -> RSA.RsaKey:
    """Check a PEM a user wants to register: an RSA public key of at least 2048 bits."""
    if not isinstance(pem, str) or len(pem) > MAX_PUBLIC_KEY_CHARS:
        raise AuthError("public_key must be a PEM string")
    try:
        key = public_key.import_public(pem.encode("ascii"))
    except (ValueError, IndexError, TypeError, UnicodeError):
        raise AuthError("public_key is not a valid RSA public key") from None
    if key.has_private() or key.size_in_bits() < MIN_USER_KEY_BITS:
        raise AuthError(f"public_key must be a public RSA key of at least "
                        f"{MIN_USER_KEY_BITS} bits")
    return key


# ============================================================================
# Command line
# ============================================================================
 
def main() -> None:
    from authentication import JsonUserStore
    from keys.key_manager import KeyManager
    from storage.message_store import load_or_create_storage_key
 
    parser = argparse.ArgumentParser(description="Secure chat server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
 
    # The server's RSA key is kept by KeyManager (data/keys/server.pem), encrypted
    # with a password from SECURE_CHAT_SERVER_PASSWORD or typed at startup.
    password = os.environ.get("SECURE_CHAT_SERVER_PASSWORD") or getpass.getpass(
        "Server key password: ")
    keys = KeyManager()
    server_key = (keys.load_private_key("server", password) if keys.has_keys("server")
                  else keys.create_keys("server", password))
 
    # Token secret is new on every start, so restarting the server logs everyone out.
    auth = AuthService(token_secret=secrets.token_bytes(32), store=JsonUserStore())
    store = MessageStore(load_or_create_storage_key())
    server = ChatServer(server_key, auth, store, args.host, args.port)
    print(f"Listening on {server.address[0]}:{server.address[1]}")
    print(f"Server fingerprint: {keys.fingerprint('server')}  (clients should check this)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.stop()
 
 
if __name__ == "__main__":
    main()
 