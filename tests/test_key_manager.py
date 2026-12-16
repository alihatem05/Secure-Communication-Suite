import sys
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from crypto import public_key  # noqa: E402
from keys.key_manager import KeyManagerError, KeyManager  # noqa: E402
 
PW = "purple tiger river 42"
 
 
@pytest.fixture(scope="module")
def km(tmp_path_factory):
    km = KeyManager(tmp_path_factory.mktemp("keys"))
    km.create_keys("alice", PW)
    return km
 
 
def test_private_key_round_trip(km):
    key = km.load_private_key("alice", PW)
    sig = public_key.sign(key, b"hi")
    assert public_key.verify(km.load_public_key("alice"), b"hi", sig)
 
 
def test_private_key_is_encrypted_on_disk(km):
    text = (km.key_dir / "alice.pem").read_text()
    assert "ENCRYPTED PRIVATE KEY" in text
 
 
def test_wrong_password_rejected(km):
    with pytest.raises(KeyManagerError):
        km.load_private_key("alice", "wrong password here")
 
 
def test_no_overwrite(km):
    with pytest.raises(KeyManagerError):
        km.create_keys("alice", PW)
 
 
@pytest.mark.parametrize("name", ["../evil", "a/b", "", "..", "x" * 65])
def test_bad_usernames_rejected(km, name):
    with pytest.raises(KeyManagerError):
        km.has_keys(name)
 
 
def test_fingerprint_stable(km):
    assert km.fingerprint("alice") == km.fingerprint("alice")
 
 
def test_change_password(km):
    km.change_password("alice", PW, "a brand new passphrase")
    km.load_private_key("alice", "a brand new passphrase")
    with pytest.raises(KeyManagerError):
        km.load_private_key("alice", PW)
    km.change_password("alice", "a brand new passphrase", PW)
 
 
def test_missing_user(km):
    with pytest.raises(KeyManagerError):
        km.load_public_key("nobody")
 