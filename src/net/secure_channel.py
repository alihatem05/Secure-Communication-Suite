"""The handshake, and the encrypted channel that comes out of it.
 
This is where crypto/, keys/ and net/protocol.py come together.
 
    client                                   server
      | -- HELLO {version, nonce_c} -------->  |
      | <-- HELLO {public_key, fingerprint,    |
      |            nonce_s} ------------------ |
      |   client checks the fingerprint (pinning, if it knows it)
      | -- KEY_EXCHANGE {offer} ------------>  |   offer = AES session key wrapped
      |                                        |   with the server's RSA key (OAEP)
      | <== KEY_EXCHANGE {status: ok,          |   first encrypted frame = key confirmation
      |       transcript} ==================== |
      | <=========== encrypted frames =======> |
 
- The offer's context is "secure-chat-v2|<server fingerprint>|<nonce_c>|<nonce_s>",
  so an offer recorded from an old connection is useless in a new one (the server
  picks a fresh nonce_s every time) and can't be aimed at a different server.
- The context is bound to the wrapped key cryptographically, twice:
    1. It is the RSA-OAEP label (keys/key_exchange.py). An old wrapped key sent with
       the new connection's context string fails to unwrap.
    2. The per-direction AES keys are derived with HKDF from the session key AND the
       transcript hash = SHA-256(version, nonce_c, nonce_s, fingerprint, wrapped key,
       context). Even the same session key gives different frame keys on a
       different connection, so recorded frames can't be replayed into it.
  The server's confirmation is encrypted under those keys and repeats the
  transcript hash, so the client knows the server saw exactly the same handshake.
- The offer is not signed: the client has no key of its own before it logs in.
  The client authenticates the *server* by its fingerprint; the server authenticates
  the *user* afterwards with a password, inside the encrypted channel.
- Without a pinned fingerprint the first connection is trust-on-first-use: a
  man-in-the-middle could present its own key. Show the fingerprint to the user and
  pin it (expected_fingerprint=...) on later connections.
"""
import json
import secrets
import socket
import threading
 
from Crypto.PublicKey import RSA
 
from crypto import public_key
from crypto.hashing import sha256
from keys import key_exchange
from keys.key_exchange import KeyExchangeError
 
from .protocol import (ERROR, HELLO, KEY_EXCHANGE, PROTOCOL_VERSION, FrameCipher,
                       ProtocolError, decode_message, encode_message, expect,
                       recv_frame, send_frame)
 
NONCE_BYTES = 16
HANDSHAKE_TIMEOUT = 10.0        # seconds
 
 
class HandshakeError(ProtocolError):
    """The handshake failed: bad message, wrong server key, or a forged/replayed offer."""
 
 
def handshake_context(server_fingerprint: str, client_nonce: str, server_nonce: str) -> str:
    return f"{PROTOCOL_VERSION}|{server_fingerprint}|{client_nonce}|{server_nonce}"
 
 
def transcript_hash(server_fingerprint: str, client_nonce: str, server_nonce: str,
                    offer: dict) -> bytes:
    """SHA-256 over everything both sides saw in the handshake."""
    return sha256(json.dumps([PROTOCOL_VERSION, client_nonce, server_nonce,
                              server_fingerprint, offer.get("wrapped_key"),
                              offer.get("context")]).encode("utf-8"))


def _new_nonce() -> str:
    return secrets.token_hex(NONCE_BYTES)
 
 
def _valid_nonce(value) -> bool:
    if not isinstance(value, str) or len(value) != 2 * NONCE_BYTES:
        return False
    try:
        bytes.fromhex(value)
        return True
    except ValueError:
        return False
 
 
def _recv_plain(sock: socket.socket, msg_type: str) -> dict:
    return expect(decode_message(recv_frame(sock)), msg_type)
 
 
# ============================================================================
# The encrypted channel
# ============================================================================
 
class SecureChannel:
    """Send and receive JSON messages over an encrypted, replay-protected connection.
 
    send() can be called from several threads at once (the server relays messages
    into a user's channel from other users' threads); recv() from one thread.
    """
 
    def __init__(self, sock: socket.socket, session_key: bytes, is_server: bool,
                 peer_fingerprint: str | None = None, transcript: bytes = b""):
        self.sock = sock
        self.peer_fingerprint = peer_fingerprint      # set on the client side
        self.transcript = transcript
        self._cipher = FrameCipher(session_key, is_server, transcript)
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
 
    def send(self, msg_type: str, **fields) -> None:
        plaintext = encode_message(msg_type, **fields)
        with self._send_lock:       # counter order must match the order on the wire
            send_frame(self.sock, self._cipher.seal(plaintext))
 
    def recv(self) -> dict:
        with self._recv_lock:
            return decode_message(self._cipher.open(recv_frame(self.sock)))
 
    def close(self) -> None:
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
 
 
# ============================================================================
# Handshake, server side
# ============================================================================
 
def server_handshake(sock: socket.socket, server_private: RSA.RsaKey) -> SecureChannel:
    """Run the server half of the handshake. Raises HandshakeError on failure."""
    old_timeout = sock.gettimeout()
    sock.settimeout(HANDSHAKE_TIMEOUT)
    try:
        hello = _recv_plain(sock, HELLO)
        client_nonce = hello.get("nonce")
        if hello.get("version") != PROTOCOL_VERSION or not _valid_nonce(client_nonce):
            raise HandshakeError("bad client HELLO")
 
        pem = public_key.export_public(server_private)
        fp = key_exchange.fingerprint(server_private.publickey())
        server_nonce = _new_nonce()
        send_frame(sock, encode_message(HELLO, version=PROTOCOL_VERSION,
                                        public_key=pem.decode("ascii"),
                                        fingerprint=fp, nonce=server_nonce))
 
        offer = _recv_plain(sock, KEY_EXCHANGE).get("offer")
        if not isinstance(offer, dict):
            raise HandshakeError("KEY_EXCHANGE has no offer")
        try:
            session_key = key_exchange.accept_offer(
                offer, server_private,
                expected_context=handshake_context(fp, client_nonce, server_nonce))
        except KeyExchangeError as exc:
            raise HandshakeError(f"key exchange failed: {exc}") from None
 
        transcript = transcript_hash(fp, client_nonce, server_nonce, offer)
        channel = SecureChannel(sock, session_key, is_server=True, transcript=transcript)
        channel.send(KEY_EXCHANGE, status="ok",       # key confirmation
                     transcript=transcript.hex())
        return channel
    except HandshakeError as exc:
        _try_send_error(sock, str(exc))
        raise
    except ProtocolError as exc:
        _try_send_error(sock, "handshake failed")
        raise HandshakeError(str(exc)) from None
    finally:
        sock.settimeout(old_timeout)
 
 
def _try_send_error(sock: socket.socket, text: str) -> None:
    try:
        send_frame(sock, encode_message(ERROR, error=text))
    except OSError:
        pass
 
 
# ============================================================================
# Handshake, client side
# ============================================================================
 
def client_handshake(sock: socket.socket,
                     expected_fingerprint: str | None = None) -> SecureChannel:
    """Run the client half. Pass expected_fingerprint to pin the server's key."""
    old_timeout = sock.gettimeout()
    sock.settimeout(HANDSHAKE_TIMEOUT)
    try:
        client_nonce = _new_nonce()
        send_frame(sock, encode_message(HELLO, version=PROTOCOL_VERSION, nonce=client_nonce))
 
        hello = _recv_plain(sock, HELLO)
        server_nonce = hello.get("nonce")
        try:
            server_pub = public_key.import_public(hello["public_key"].encode("ascii"))
        except (KeyError, AttributeError, ValueError, IndexError, TypeError):
            raise HandshakeError("server sent an invalid public key") from None
        if server_pub.has_private() or not _valid_nonce(server_nonce):
            raise HandshakeError("bad server HELLO")
 
        fp = key_exchange.fingerprint(server_pub)      # computed, not trusted
        if hello.get("fingerprint") != fp:
            raise HandshakeError("server fingerprint does not match its public key")
        if expected_fingerprint is not None and fp != expected_fingerprint:
            raise HandshakeError(f"server key changed! expected {expected_fingerprint}, got {fp}")
 
        offer, session_key = key_exchange.create_offer(
            server_pub, context=handshake_context(fp, client_nonce, server_nonce))
        send_frame(sock, encode_message(KEY_EXCHANGE, offer=offer))
 
        transcript = transcript_hash(fp, client_nonce, server_nonce, offer)
        channel = SecureChannel(sock, session_key, is_server=False, peer_fingerprint=fp,
                                transcript=transcript)
        try:
            reply = channel.recv()
        except ProtocolError:
            raise HandshakeError("server did not confirm the session key") from None
        if reply.get("type") != KEY_EXCHANGE or reply.get("status") != "ok" \
                or reply.get("transcript") != transcript.hex():
            raise HandshakeError("server did not confirm the session key")
        return channel
    except HandshakeError:
        raise
    except ProtocolError as exc:
        raise HandshakeError(str(exc)) from None
    finally:
        sock.settimeout(old_timeout)
 