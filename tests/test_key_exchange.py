import base64
import sys
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from crypto import block_cipher, public_key  # noqa: E402
from keys.key_exchange import (KeyExchangeError, accept_offer,  # noqa: E402
                               create_offer, fingerprint)
 
 
@pytest.fixture(scope="module")
def keys():
    return {n: public_key.generate_keypair() for n in ("alice", "bob", "mallory")}
 
 
def test_signed_exchange_works(keys):
    offer, k1 = create_offer(keys["bob"].publickey(), keys["alice"], "chat")
    k2 = accept_offer(offer, keys["bob"], keys["alice"].publickey(), "chat")
    assert k1 == k2
    # the shared key really works for AES
    assert block_cipher.decrypt(k2, block_cipher.encrypt(k1, b"hi bob")) == b"hi bob"
 
 
def test_unsigned_exchange_works_without_sender_check(keys):
    offer, k1 = create_offer(keys["bob"].publickey())
    assert accept_offer(offer, keys["bob"]) == k1
 
 
def test_unsigned_offer_rejected_when_signature_required(keys):
    offer, _ = create_offer(keys["bob"].publickey())
    with pytest.raises(KeyExchangeError):
        accept_offer(offer, keys["bob"], keys["alice"].publickey())
 
 
def test_forged_sender_rejected(keys):
    offer, _ = create_offer(keys["bob"].publickey(), keys["mallory"], "chat")
    with pytest.raises(KeyExchangeError):
        accept_offer(offer, keys["bob"], keys["alice"].publickey(), "chat")
 
 
def test_swapped_key_rejected(keys):
    offer, _ = create_offer(keys["bob"].publickey(), keys["alice"], "chat")
    other, _ = create_offer(keys["bob"].publickey())
    offer["wrapped_key"] = other["wrapped_key"]
    with pytest.raises(KeyExchangeError):
        accept_offer(offer, keys["bob"], keys["alice"].publickey(), "chat")
 
 
def test_wrong_recipient_cannot_unwrap(keys):
    offer, _ = create_offer(keys["bob"].publickey())
    with pytest.raises(KeyExchangeError):
        accept_offer(offer, keys["mallory"])
 
 
def test_context_must_match(keys):
    offer, _ = create_offer(keys["bob"].publickey(), keys["alice"], "chat")
    with pytest.raises(KeyExchangeError):
        accept_offer(offer, keys["bob"], keys["alice"].publickey(), "file-transfer")
 
 
def test_changed_context_breaks_signature(keys):
    offer, _ = create_offer(keys["bob"].publickey(), keys["alice"], "chat")
    offer["context"] = "admin"
    with pytest.raises(KeyExchangeError):
        accept_offer(offer, keys["bob"], keys["alice"].publickey())
 
 
@pytest.mark.parametrize("bad", [{}, {"context": "x"}, {"context": 1, "wrapped_key": "AA=="},
                                 {"context": "x", "wrapped_key": "not base64!!"}])
def test_malformed_offers_rejected(keys, bad):
    with pytest.raises(KeyExchangeError):
        accept_offer(bad, keys["bob"])
 
 
def test_fingerprint_differs_per_key(keys):
    assert fingerprint(keys["alice"]) != fingerprint(keys["bob"])
    assert fingerprint(keys["alice"]) == fingerprint(keys["alice"].publickey())
 

def test_context_is_bound_to_the_wrapped_key(keys):
    """Changing the context field of an unsigned offer makes it fail to unwrap
    (the context is the RSA-OAEP label), even without expected_context."""
    offer, k1 = create_offer(keys["bob"].publickey(), context="session-1")
    assert accept_offer(offer, keys["bob"]) == k1
    with pytest.raises(KeyExchangeError, match="unwrap"):
        accept_offer({**offer, "context": "session-2"}, keys["bob"])
    with pytest.raises(KeyExchangeError, match="unwrap"):
        accept_offer({**offer, "context": "session-2"}, keys["bob"],
                     expected_context="session-2")
