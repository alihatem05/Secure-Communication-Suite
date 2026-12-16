"""Tests for net/secure_channel.py: the handshake and the encrypted channel."""
import socket
import sys
import threading
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from crypto import public_key  # noqa: E402
from keys import key_exchange  # noqa: E402
from net import secure_channel  # noqa: E402
from net.protocol import (KEY_EXCHANGE, MSG, ProtocolError, decode_message,  # noqa: E402
                          encode_message, recv_frame, send_frame)
from net.secure_channel import HandshakeError, client_handshake, server_handshake  # noqa: E402
 
 
@pytest.fixture(scope="module")
def server_key():
    return public_key.generate_keypair()
 
 
@pytest.fixture(scope="module")
def other_key():
    return public_key.generate_keypair()
 
 
def run_server(sock, key):
    """Run server_handshake in a thread; returns a dict that gets 'channel' or 'error'."""
    result = {}
 
    def target():
        try:
            result["channel"] = server_handshake(sock, key)
        except Exception as exc:  # noqa: BLE001
            result["error"] = exc
 
    t = threading.Thread(target=target)
    t.start()
    result["thread"] = t
    return result
 
 
def connected(server_key):
    c, s = socket.socketpair()
    srv = run_server(s, server_key)
    chan = client_handshake(c)
    srv["thread"].join(5)
    return chan, srv["channel"]
 
 
def test_handshake_and_messages_both_ways(server_key):
    client, server = connected(server_key)
    client.send(MSG, body="hello server")
    assert server.recv()["body"] == "hello server"
    server.send(MSG, body="hello client")
    assert client.recv()["body"] == "hello client"
    assert client.peer_fingerprint == key_exchange.fingerprint(server_key.publickey())
 
 
def test_pinned_fingerprint_accepted(server_key):
    c, s = socket.socketpair()
    run_server(s, server_key)
    fp = key_exchange.fingerprint(server_key.publickey())
    assert client_handshake(c, expected_fingerprint=fp).peer_fingerprint == fp
 
 
def test_wrong_pinned_fingerprint_rejected(server_key, other_key):
    """An impostor server (different key) is caught by pinning."""
    c, s = socket.socketpair()
    run_server(s, other_key)
    fp = key_exchange.fingerprint(server_key.publickey())
    with pytest.raises(HandshakeError, match="key changed"):
        client_handshake(c, expected_fingerprint=fp)
    c.close()
 
 
def test_lying_fingerprint_rejected(server_key, other_key):
    """A server that sends key B but claims key A's fingerprint is caught."""
    c, s = socket.socketpair()
    result = {}
 
    def client():
        try:
            client_handshake(c)
        except HandshakeError as exc:
            result["error"] = exc
 
    t = threading.Thread(target=client)
    t.start()
    decode_message(recv_frame(s))                                # client HELLO
    send_frame(s, encode_message(
        "HELLO", version="secure-chat-v1",
        public_key=public_key.export_public(other_key).decode(),
        fingerprint=key_exchange.fingerprint(server_key.publickey()), nonce="00" * 16))
    t.join(5)
    assert "does not match" in str(result["error"])
    c.close()
    s.close()
 
 
def test_offer_for_wrong_key_rejected(server_key, other_key):
    """The client wraps the session key for a key the server doesn't hold."""
    c, s = socket.socketpair()
    srv = run_server(s, server_key)
    send_frame(c, encode_message("HELLO", version="secure-chat-v1", nonce="ab" * 16))
    hello = decode_message(recv_frame(c))
    ctx = secure_channel.handshake_context(hello["fingerprint"], "ab" * 16, hello["nonce"])
    offer, _ = key_exchange.create_offer(other_key.publickey(), context=ctx)
    send_frame(c, encode_message(KEY_EXCHANGE, offer=offer))
    srv["thread"].join(5)
    assert isinstance(srv["error"], HandshakeError)
    assert decode_message(recv_frame(c))["type"] == "ERROR"
 
 
def test_replayed_offer_rejected(server_key):
    """A KEY_EXCHANGE recorded from one connection is refused on a new connection."""
    # connection 1: record the client's offer
    c1, s1 = socket.socketpair()
    run_server(s1, server_key)
    send_frame(c1, encode_message("HELLO", version="secure-chat-v1", nonce="ab" * 16))
    hello1 = decode_message(recv_frame(c1))
    ctx1 = secure_channel.handshake_context(hello1["fingerprint"], "ab" * 16, hello1["nonce"])
    offer, _ = key_exchange.create_offer(server_key.publickey(), context=ctx1)
    send_frame(c1, encode_message(KEY_EXCHANGE, offer=offer))
 
    # connection 2: replay the same HELLO and offer
    c2, s2 = socket.socketpair()
    srv2 = run_server(s2, server_key)
    send_frame(c2, encode_message("HELLO", version="secure-chat-v1", nonce="ab" * 16))
    recv_frame(c2)
    send_frame(c2, encode_message(KEY_EXCHANGE, offer=offer))
    srv2["thread"].join(5)
    assert isinstance(srv2["error"], HandshakeError)
    assert "context" in str(srv2["error"])
 
 
def test_bad_client_hello_rejected(server_key):
    c, s = socket.socketpair()
    srv = run_server(s, server_key)
    send_frame(c, encode_message("HELLO", version="secure-chat-v0", nonce="zz"))
    srv["thread"].join(5)
    assert isinstance(srv["error"], HandshakeError)
 
 
def test_tampered_frame_on_the_wire(server_key):
    client, server = connected(server_key)
    # build a real encrypted frame, flip one bit, and push it under the channel
    frame = bytearray(client._cipher.seal(encode_message(MSG, body="hi")))
    frame[-3] ^= 0x40
    send_frame(client.sock, bytes(frame))
    with pytest.raises(ProtocolError):
        server.recv()
 
 
def test_replayed_frame_on_the_wire(server_key):
    client, server = connected(server_key)
    frame = client._cipher.seal(encode_message(MSG, body="pay 10"))
    send_frame(client.sock, frame)
    assert server.recv()["body"] == "pay 10"
    send_frame(client.sock, frame)
    with pytest.raises(ProtocolError, match="replayed"):
        server.recv()
 
 
def test_plaintext_injection_rejected(server_key):
    """After the handshake, an unencrypted message is not accepted."""
    client, server = connected(server_key)
    send_frame(client.sock, encode_message(MSG, body="sneaky"))
    with pytest.raises(ProtocolError):
        server.recv()
 
 
def test_concurrent_sends_keep_counter_order(server_key):
    client, server = connected(server_key)
    threads = [threading.Thread(target=lambda i=i: [client.send(MSG, n=i) for _ in range(20)])
               for i in range(4)]
    for t in threads:
        t.start()
    received = [server.recv() for _ in range(80)]
    for t in threads:
        t.join()
    assert len(received) == 80
 