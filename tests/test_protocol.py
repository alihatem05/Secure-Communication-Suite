"""Tests for net/protocol.py: framing, messages, and encrypted frames."""
import socket
import sys
import threading
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from crypto import block_cipher  # noqa: E402
from net import protocol  # noqa: E402
from net.protocol import (MSG, ConnectionClosed, FrameCipher, ProtocolError,  # noqa: E402
                          decode_message, encode_message, recv_frame, send_frame)
 
 
@pytest.fixture
def pair():
    a, b = socket.socketpair()
    yield a, b
    a.close()
    b.close()
 
 
# ---------------------------------------------------------------- framing
def test_frame_round_trip(pair):
    a, b = pair
    send_frame(a, b"hello")
    send_frame(a, b"")
    assert recv_frame(b) == b"hello"
    assert recv_frame(b) == b""
 
 
def test_frame_arrives_in_pieces(pair):
    a, b = pair
    payload = b"x" * 5000
    data = len(payload).to_bytes(4, "big") + payload
 
    def dribble():                            # send it 7 bytes at a time
        for i in range(0, len(data), 7):
            a.sendall(data[i:i + 7])
 
    t = threading.Thread(target=dribble)
    t.start()
    assert recv_frame(b) == payload
    t.join()
 
 
def test_oversized_frame_refused_on_send(pair):
    with pytest.raises(ProtocolError):
        send_frame(pair[0], b"x" * (protocol.MAX_FRAME_SIZE + 1))
 
 
def test_oversized_length_refused_on_receive(pair):
    a, b = pair
    a.sendall((protocol.MAX_FRAME_SIZE + 1).to_bytes(4, "big"))
    with pytest.raises(ProtocolError, match="too large"):
        recv_frame(b)
 
 
def test_closed_connection(pair):
    a, b = pair
    a.sendall(b"\x00\x00\x00\x10abc")         # promises 16 bytes, sends 3, then closes
    a.close()
    with pytest.raises(ConnectionClosed):
        recv_frame(b)
 
 
# ---------------------------------------------------------------- messages
def test_message_round_trip():
    msg = decode_message(encode_message(MSG, to="bob", body="hi"))
    assert msg == {"type": "MSG", "to": "bob", "body": "hi"}
 
 
@pytest.mark.parametrize("raw", [b"not json", b"[1, 2]", b'{"type": "NOPE"}', b"{}", b"\xff\xfe"])
def test_bad_messages_rejected(raw):
    with pytest.raises(ProtocolError):
        decode_message(raw)
 
 
def test_unknown_type_cannot_be_encoded():
    with pytest.raises(ProtocolError):
        encode_message("NOPE")
 
 
# ---------------------------------------------------------------- encrypted frames
@pytest.fixture
def ciphers():
    key = block_cipher.generate_key()
    return FrameCipher(key, is_server=False), FrameCipher(key, is_server=True)
 
 
def test_encrypted_round_trip_both_directions(ciphers):
    client, server = ciphers
    for i in range(3):
        assert server.open(client.seal(f"c{i}".encode())) == f"c{i}".encode()
        assert client.open(server.seal(f"s{i}".encode())) == f"s{i}".encode()
 
 
def test_ciphertext_hides_plaintext(ciphers):
    client, _ = ciphers
    assert b"secret" not in client.seal(b"secret secret secret")
 
 
def test_tampered_frame_rejected(ciphers):
    client, server = ciphers
    frame = bytearray(client.seal(b"pay alice 10"))
    frame[-1] ^= 1
    with pytest.raises(ProtocolError, match="authentication"):
        server.open(bytes(frame))
 
 
def test_tampered_counter_rejected(ciphers):
    client, server = ciphers
    client.seal(b"first")                      # counter 0, never delivered
    frame = bytearray(client.seal(b"second"))  # counter 1
    frame[7] = 0                               # rewrite counter to 0
    with pytest.raises(ProtocolError, match="authentication"):
        server.open(bytes(frame))
 
 
def test_replay_rejected(ciphers):
    client, server = ciphers
    frame = client.seal(b"transfer")
    server.open(frame)
    with pytest.raises(ProtocolError, match="replayed"):
        server.open(frame)
 
 
def test_reorder_rejected(ciphers):
    client, server = ciphers
    first, second = client.seal(b"1"), client.seal(b"2")
    with pytest.raises(ProtocolError, match="out-of-order"):
        server.open(second)
    assert server.open(first) == b"1"          # a rejected frame doesn't move the counter
 
 
def test_reflected_frame_rejected(ciphers):
    client, _ = ciphers
    with pytest.raises(ProtocolError):
        client.open(client.seal(b"echo"))      # own frame sent back: wrong direction
 
 
def test_wrong_key_rejected():
    client = FrameCipher(block_cipher.generate_key(), is_server=False)
    server = FrameCipher(block_cipher.generate_key(), is_server=True)
    with pytest.raises(ProtocolError):
        server.open(client.seal(b"hi"))
 
 
def test_short_frame_rejected(ciphers):
    with pytest.raises(ProtocolError):
        ciphers[1].open(b"\x00\x01")
 