"""Minimal chat client, mainly to demonstrate and test the server.
 
    client = ChatClient("127.0.0.1", 5000)
    print(client.connect())                 # server fingerprint: check it once, then pin it
    client.register("alice", "purple tiger river 42")
    client.login("alice", "purple tiger river 42")
    client.send_message("bob", "hi bob")
    msg = client.receive(timeout=5)         # {"from": ..., "to": ..., "body": ..., ...}
 
A background thread reads every frame: chat messages pushed by the server go to an
inbox (receive()), everything else is the answer to our last request.
 
Optional per-user signatures: pass signing_key=<your RSA private key> to
send_message(); the recipient checks it with verify_message() and the sender's
public key. The signature covers sender, recipient and body, so the server (or
anyone with the storage key) can't change the text or claim another sender
without it showing. It does not stop the same signed message being re-sent.
 
Run it:   python -m net.client --port 5000 [--fingerprint ab12:...]   (from src/)
"""
import argparse
import base64
import getpass
import json
import queue
import socket
import threading
 
from Crypto.PublicKey import RSA
 
from crypto import public_key
 
from .protocol import AUTH, ERROR, MSG, ProtocolError
from .secure_channel import client_handshake
 
 
class ServerError(Exception):
    """The server answered a request with ERROR."""
 
 
# ============================================================================
# Message signatures (end-to-end, optional)
# ============================================================================
 
def signed_bytes(sender: str, recipient: str, body: str) -> bytes:
    return b"chat-msg|" + json.dumps([sender, recipient, body]).encode("utf-8")
 
 
def sign_message(private_key: RSA.RsaKey, sender: str, recipient: str, body: str) -> str:
    sig = public_key.sign(private_key, signed_bytes(sender, recipient, body))
    return base64.b64encode(sig).decode("ascii")
 
 
def verify_message(sender_public: RSA.RsaKey, msg: dict) -> bool:
    """True if a received message carries a valid signature by sender_public."""
    try:
        sig = base64.b64decode(msg["signature"], validate=True)
        data = signed_bytes(msg["from"], msg["to"], msg["body"])
    except (KeyError, TypeError, ValueError):
        return False
    return public_key.verify(sender_public, data, sig)
 
 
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
        self._inbox: queue.Queue = queue.Queue()      # chat messages pushed to us
        self._replies: queue.Queue = queue.Queue()    # answers to our requests
 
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
                else:
                    self._replies.put(msg)
        except (ProtocolError, OSError):
            self._replies.put(None)                   # wake up anyone waiting
            self._inbox.put(None)
 
    def _request(self, msg_type: str, **fields) -> dict:
        self.channel.send(msg_type, **fields)
        try:
            reply = self._replies.get(timeout=self.timeout)
        except queue.Empty:
            raise ServerError("no reply from server") from None
        if reply is None:
            raise ConnectionError("connection closed")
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
        self._request(AUTH, action="logout")
        self.username = self.token = None
 
    def send_message(self, to: str, body: str, signing_key: RSA.RsaKey | None = None) -> int:
        """Send a chat message. Returns the id the server stored it under."""
        fields = {"token": self.token, "to": to, "body": body}
        if signing_key is not None:
            fields["signature"] = sign_message(signing_key, self.username, to, body)
        return self._request(MSG, **fields)["id"]
 
    def receive(self, timeout: float | None = None) -> dict | None:
        """Next incoming chat message, or None on timeout / closed connection."""
        try:
            return self._inbox.get(timeout=timeout)
        except queue.Empty:
            return None
 
    def close(self) -> None:
        if self.channel:
            self.channel.close()
 
 
# ============================================================================
# Command line
# ============================================================================
 
def main() -> None:
    parser = argparse.ArgumentParser(description="Secure chat client")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--fingerprint", help="expected server fingerprint (pinning)")
    args = parser.parse_args()
 
    client = ChatClient(args.host, args.port, args.fingerprint)
    fp = client.connect()
    print(f"Connected. Server fingerprint: {fp}")
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")
    if input("Register a new account? [y/N] ").strip().lower() == "y":
        client.register(username, password)
    client.login(username, password)
    print("Logged in. Type  recipient: message   (empty line to quit)")
 
    def show_incoming():
        while (msg := client.receive()) is not None:
            print(f"\n[{msg['from']}] {msg['body']}")
 
    threading.Thread(target=show_incoming, daemon=True).start()
    while line := input():
        to, _, body = line.partition(":")
        try:
            client.send_message(to.strip(), body.strip())
        except ServerError as exc:
            print(f"error: {exc}")
    client.close()
 
 
if __name__ == "__main__":
    main()
 