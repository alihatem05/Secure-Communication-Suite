import sys
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from crypto import block_cipher, hashing, public_key  # noqa: E402
 
 
# ---------------------------------------------------------------- AES-GCM
def test_aes_round_trip():
    key = block_cipher.generate_key()
    assert block_cipher.decrypt(key, block_cipher.encrypt(key, b"hello")) == b"hello"
 
 
def test_aes_new_nonce_each_time():
    key = block_cipher.generate_key()
    assert block_cipher.encrypt(key, b"same") != block_cipher.encrypt(key, b"same")
 
 
@pytest.mark.parametrize("position", [0, 12, 30])   # nonce, tag, ciphertext
def test_aes_rejects_tampering(position):
    key = block_cipher.generate_key()
    blob = bytearray(block_cipher.encrypt(key, b"attack at dawn!!"))
    blob[position] ^= 1
    with pytest.raises(ValueError):
        block_cipher.decrypt(key, bytes(blob))
 
 
def test_aes_rejects_wrong_key():
    blob = block_cipher.encrypt(block_cipher.generate_key(), b"secret")
    with pytest.raises(ValueError):
        block_cipher.decrypt(block_cipher.generate_key(), blob)
 
 
def test_aes_associated_data_must_match():
    key = block_cipher.generate_key()
    blob = block_cipher.encrypt(key, b"body", associated_data=b"from:alice")
    with pytest.raises(ValueError):
        block_cipher.decrypt(key, blob, associated_data=b"from:mallory")
 
 
# ---------------------------------------------------------------- RSA
@pytest.fixture(scope="module")
def rsa_key():
    return public_key.generate_keypair()
 
 
def test_rsa_wraps_aes_key(rsa_key):
    session_key = block_cipher.generate_key()
    pub = public_key.import_public(public_key.export_public(rsa_key))
    wrapped = public_key.encrypt(pub, session_key)
    assert public_key.decrypt(rsa_key, wrapped) == session_key
 
 
def test_rsa_signature_valid(rsa_key):
    sig = public_key.sign(rsa_key, b"msg")
    assert public_key.verify(rsa_key.publickey(), b"msg", sig)
 
 
def test_rsa_signature_rejects_changed_message(rsa_key):
    sig = public_key.sign(rsa_key, b"msg")
    assert not public_key.verify(rsa_key.publickey(), b"msg!", sig)
 
 
def test_rsa_signature_rejects_other_key(rsa_key):
    other = public_key.generate_keypair()
    sig = public_key.sign(other, b"msg")
    assert not public_key.verify(rsa_key.publickey(), b"msg", sig)
 
 
# ---------------------------------------------------------------- hashing
def test_sha256_known_vector():
    assert hashing.sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
 
 
def test_hmac_detects_change():
    key = b"k" * 32
    tag = hashing.hmac_sha256(key, b"data")
    assert hashing.verify_hmac(key, b"data", tag)
    assert not hashing.verify_hmac(key, b"datA", tag)
    assert not hashing.verify_hmac(b"x" * 32, b"data", tag)
 
 
def test_fingerprint_is_stable(rsa_key):
    pem = public_key.export_public(rsa_key)
    assert hashing.fingerprint(pem) == hashing.fingerprint(pem)
 