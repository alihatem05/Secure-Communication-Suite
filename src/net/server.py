"""Threaded chat server: handshake -> login -> chat, one thread per client.
 
For each connection:
    1. Handshake (secure_channel.server_handshake). From here on everything is encrypted.
    2. AUTH messages, handled by AuthService:
           {"type": "AUTH", "action": "register", "username": ..., "password": ...}
           {"type": "AUTH", "action": "login",    "username": ..., "password": ...}
              -> {"type": "AUTH", "status": "ok", "token": ..., "username": ...}
           {"type": "AUTH", "action": "logout"}
    3. MSG messages, only after login:
           {"type": "MSG", "token": ..., "to": "bob", "body": "hi",
            "signature", "msg_id", "signed_at": optional, see net/client.py}
              -> {"type": "MSG", "status": "stored", "id": 7}
       The token is checked on every message and must belong to the user who logged
       in on this connection. The sender is ALWAYS that user: a message that tries
       to set its own "from" is refused.
    4. Each message is saved encrypted (storage.MessageStore), then pushed to the
       recipient if they are online:
           {"type": "MSG", "id": 7, "from": "alice", "to": "bob", "body": "hi",
            "sent_at": ..., "signature": ...}
       Messages for offline users are delivered the next time they log in.
 
Any tampered, replayed or reordered frame ends the connection (the counters can't
resynchronise after that).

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
 
from Crypto.PublicKey import RSA
 
from authentication import AuthError, AuthService
from storage.message_store import MessageStore, MessageStoreError

from .protocol import AUTH, ERROR, MSG, PING, ProtocolError
from .secure_channel import SecureChannel, server_handshake
 
log = logging.getLogger("net.server")
 
MAX_BODY_CHARS = 16 * 1024
MAX_SIGNATURE_CHARS = 1024
MAX_CLIENTS = 100
AUTH_TIMEOUT = 30.0                 # seconds without a frame before login
IDLE_TIMEOUT = 10 * 60.0            # seconds without a frame after login
IO_TIMEOUT = 10.0                   # one send / one half-received frame
 
 
class ChatServer:
    def __init__(self, server_key: RSA.RsaKey, auth: AuthService, store: MessageStore,
                 host: str = "127.0.0.1", port: int = 0,
                 auth_timeout: float = AUTH_TIMEOUT, idle_timeout: float = IDLE_TIMEOUT,
                 io_timeout: float = IO_TIMEOUT, max_clients: int = MAX_CLIENTS):
        self.auth_timeout, self.idle_timeout = auth_timeout, idle_timeout
        self.io_timeout, self.max_clients = io_timeout, max_clients
        self.server_key = server_key
        self.auth = auth
        self.store = store
        self._listener = socket.create_server((host, port))
        self.address = self._listener.getsockname()[:2]      # real port if port was 0
        self._online: dict[str, SecureChannel] = {}           # username -> channel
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
                try:
                    if msg["type"] == AUTH:
                        self._handle_auth(session, msg)
                    elif msg["type"] == MSG:
                        self._handle_msg(session, msg)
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

    def _handle_auth(self, session: dict, msg: dict) -> None:
        channel = session["channel"]
        action = msg.get("action")
        username, password = msg.get("username"), msg.get("password")
        try:
            if action == "register":
                if not isinstance(username, str) or not isinstance(password, str):
                    raise AuthError("username and password are required")
                self.auth.register(username, password)
                channel.send(AUTH, status="ok", action="register")
            elif action == "login":
                if not isinstance(username, str) or not isinstance(password, str):
                    raise AuthError("username and password are required")
                token = self.auth.login(username, password)
                user_id = self.auth.verify_token(token)
                user = self.auth.store.get_by_id(user_id)
                self._go_offline(session)               # if re-logging in on this connection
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
            else:
                channel.send(ERROR, error="unknown AUTH action")
        except AuthError as exc:
            channel.send(ERROR, error=str(exc))
 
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

        stored = self.store.save(session["username"], to, body, signature,
                                 msg_id=msg_id, signed_at=signed_at)
        channel.send(MSG, status="stored", id=stored["id"])
        self._deliver(stored)
 
    # ---------------------------------------------------------------- delivery
    def _deliver(self, stored: dict) -> None:
        with self._delivery_lock:                       # only the lookup is locked
            target = self._online.get(stored["to"])
        if target is not None:
            self._send_to(target, stored)               # else: delivered at next login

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
            self._online[session["username"]] = session["channel"]
        for stored in self.store.pending_for(session["username"], skip_unreadable=True):
            if not self._send_to(session["channel"], stored):
                break
 
    def _go_offline(self, session: dict) -> None:
        with self._delivery_lock:
            name = session.get("username")
            if name and self._online.get(name) is session["channel"]:
                del self._online[name]
 
 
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
 