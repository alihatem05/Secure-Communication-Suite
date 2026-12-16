"""Wire protocol: length-prefixed frames, JSON messages, and per-frame encryption.
 
Frame on the wire:   [4-byte big-endian length][payload]
    A frame larger than MAX_FRAME_SIZE is refused on both send and receive, so a
    peer can't make us allocate gigabytes by sending a huge length.
 
Message = one JSON object in a frame, with a "type" field:
    HELLO         handshake greeting (plaintext)
    KEY_EXCHANGE  the client's wrapped session key (plaintext; safe to send in the open)
    AUTH          register / login / logout / set_public_key / change_password
                                                          (encrypted)
    MSG           a chat message, or the server's reply  (encrypted)
    KEY           ask the server for a user's public key (encrypted)
    ERROR         something went wrong                   (plaintext or encrypted)
    PING          keep-alive from the client, no reply   (encrypted)
 
After the handshake every frame is sealed by FrameCipher:
    payload = [8-byte counter][AES-256-GCM blob]
    associated data = "secure-chat-v2|<direction>|<counter>"
- Each direction has its own key and its own counter, starting at 0. The two keys
  come from HKDF-SHA256 over the session key, salted with the handshake transcript
  hash (both nonces, the server fingerprint and the wrapped key), so the keys of
  one connection are useless on any other connection.
- The receiver only accepts the exact next counter, so a replayed, dropped or
  reordered frame is rejected; a frame reflected back to its sender fails because
  the direction (and key) differ.
"""
import json
import socket
import struct
 
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

from crypto import block_cipher
 
MAX_FRAME_SIZE = 1024 * 1024            # 1 MiB
_LEN = struct.Struct(">I")              # 4-byte unsigned length
_CTR = struct.Struct(">Q")              # 8-byte unsigned counter
 
HELLO = "HELLO"
KEY_EXCHANGE = "KEY_EXCHANGE"
AUTH = "AUTH"
MSG = "MSG"
ERROR = "ERROR"
PING = "PING"
KEY = "KEY"
MESSAGE_TYPES = {HELLO, KEY_EXCHANGE, AUTH, MSG, ERROR, PING, KEY}
 
PROTOCOL_VERSION = "secure-chat-v2"
CLIENT_TO_SERVER = "c2s"
SERVER_TO_CLIENT = "s2c"
 
 
class ProtocolError(Exception):
    """A frame or message is malformed, too big, forged, replayed or out of order."""
 
 
class ConnectionClosed(ProtocolError):
    """The peer closed the connection."""
 
 
# ============================================================================
# Framing
# ============================================================================
 
def send_frame(sock: socket.socket, payload: bytes) -> None:
    if len(payload) > MAX_FRAME_SIZE:
        raise ProtocolError(f"frame too large ({len(payload)} bytes)")
    sock.sendall(_LEN.pack(len(payload)) + payload)
 
 
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes (recv may return fewer than asked)."""
    chunks = []
    while n:
        chunk = sock.recv(min(n, 65536))
        if not chunk:
            raise ConnectionClosed("connection closed by peer")
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)
 
 
def recv_frame(sock: socket.socket) -> bytes:
    (length,) = _LEN.unpack(_recv_exact(sock, _LEN.size))
    if length > MAX_FRAME_SIZE:
        raise ProtocolError(f"frame too large ({length} bytes)")
    return _recv_exact(sock, length)
 
 
# ============================================================================
# Messages
# ============================================================================
 
def encode_message(msg_type: str, **fields) -> bytes:
    """Build a message, e.g. encode_message(MSG, to="bob", body="hi")."""
    if msg_type not in MESSAGE_TYPES:
        raise ProtocolError(f"unknown message type {msg_type!r}")
    return json.dumps({"type": msg_type, **fields}, separators=(",", ":")).encode("utf-8")
 
 
def decode_message(data: bytes) -> dict:
    """Parse and check a message. Raises ProtocolError if it isn't one."""
    try:
        msg = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProtocolError("message is not valid JSON") from None
    if not isinstance(msg, dict) or msg.get("type") not in MESSAGE_TYPES:
        raise ProtocolError("message has no valid type")
    return msg
 
 
def expect(msg: dict, msg_type: str) -> dict:
    """Return msg if it has the expected type; an ERROR or anything else raises."""
    if msg["type"] == ERROR and msg_type != ERROR:
        raise ProtocolError(f"peer error: {msg.get('error', 'unknown')}")
    if msg["type"] != msg_type:
        raise ProtocolError(f"expected {msg_type}, got {msg['type']}")
    return msg
 
 
# ============================================================================
# Encrypted frames
# ============================================================================
 
def derive_direction_keys(session_key: bytes, transcript: bytes = b"") -> dict[str, bytes]:
    """Two independent AES-256 keys from one session key: one per direction.

    HKDF-SHA256 with the handshake transcript hash as the salt, so both keys depend
    on this connection's nonces and key offer, not only on the session key."""
    return {d: HKDF(session_key, block_cipher.KEY_BYTES, transcript, SHA256,
                    context=f"{PROTOCOL_VERSION}|key|{d}".encode("ascii"))
            for d in (CLIENT_TO_SERVER, SERVER_TO_CLIENT)}
 
 
def _aad(direction: str, counter: int) -> bytes:
    return f"{PROTOCOL_VERSION}|{direction}|{counter}".encode("ascii")
 
 
class FrameCipher:
    """Seals outgoing and opens incoming frames for one side of a connection.
 
    is_server picks which direction is "mine" for sending.
    Not thread-safe by itself: SecureChannel wraps it in locks.
    """
 
    def __init__(self, session_key: bytes, is_server: bool, transcript: bytes = b""):
        keys = derive_direction_keys(session_key, transcript)
        self.send_dir = SERVER_TO_CLIENT if is_server else CLIENT_TO_SERVER
        self.recv_dir = CLIENT_TO_SERVER if is_server else SERVER_TO_CLIENT
        self._send_key = keys[self.send_dir]
        self._recv_key = keys[self.recv_dir]
        self.send_counter = 0
        self.recv_counter = 0
 
    def seal(self, plaintext: bytes) -> bytes:
        counter = self.send_counter
        self.send_counter += 1
        blob = block_cipher.encrypt(self._send_key, plaintext, _aad(self.send_dir, counter))
        return _CTR.pack(counter) + blob
 
    def open(self, payload: bytes) -> bytes:
        if len(payload) < _CTR.size:
            raise ProtocolError("encrypted frame too short")
        (counter,) = _CTR.unpack(payload[:_CTR.size])
        if counter != self.recv_counter:
            raise ProtocolError(f"replayed or out-of-order frame (got {counter}, "
                                f"expected {self.recv_counter})")
        try:
            plaintext = block_cipher.decrypt(self._recv_key, payload[_CTR.size:],
                                             _aad(self.recv_dir, counter))
        except ValueError:
            raise ProtocolError("frame failed authentication (tampered or wrong key)") from None
        self.recv_counter += 1
        return plaintext
 