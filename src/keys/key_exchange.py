"""Key distribution: share a fresh AES session key using RSA.
 
Flow (client -> server, or alice -> bob):
    1. Sender:    offer, session_key = create_offer(recipient_public_key, sender_private_key)
    2. Send `offer` over the network (it is safe to send in the open).
    3. Recipient: session_key = accept_offer(offer, recipient_private_key, sender_public_key)
 
- The session key is wrapped with RSA-OAEP, so only the recipient's private key can
  unwrap it (confidentiality).
- The sender signs the wrapped key plus a context string with RSA-PSS, so the recipient
  knows who sent it and that nobody swapped it (authenticity). The signature is optional
  for a client talking to a server before login, when the client has no key yet.
- `context` binds the key to its use (e.g. "chat-session:alice->server"), so a key
  offer captured in one place can't be replayed somewhere else. The context is used
  as the RSA-OAEP *label*, so it is part of the wrapped key itself: changing the
  context field of an offer (signed or not) makes unwrapping fail.
"""
import base64
 
from Crypto.PublicKey import RSA
 
from crypto import block_cipher, public_key
from crypto.hashing import fingerprint as _fingerprint
 
__all__ = ["KeyExchangeError", "create_offer", "accept_offer", "fingerprint"]
 
 
class KeyExchangeError(Exception):
    """The key offer is malformed, unsigned when it must be signed, or forged."""
 
 
def _label(context: str) -> bytes:
    """OAEP label: binds the wrapped key to its context."""
    return b"key-offer|" + context.encode("utf-8")


def _signed_bytes(wrapped_key: bytes, context: str) -> bytes:
    return b"key-offer|" + context.encode("utf-8") + b"|" + wrapped_key
 
 
def create_offer(recipient_public: RSA.RsaKey,
                 sender_private: RSA.RsaKey | None = None,
                 context: str = "session") -> tuple[dict, bytes]:
    """Make a new AES-256 session key and wrap it for the recipient.
 
    Returns (offer, session_key). `offer` is a JSON-friendly dict to send.
    """
    session_key = block_cipher.generate_key()
    wrapped = public_key.encrypt(recipient_public, session_key, label=_label(context))
    offer = {"context": context,
             "wrapped_key": base64.b64encode(wrapped).decode("ascii")}
    if sender_private is not None:
        sig = public_key.sign(sender_private, _signed_bytes(wrapped, context))
        offer["signature"] = base64.b64encode(sig).decode("ascii")
    return offer, session_key
 
 
def accept_offer(offer: dict, recipient_private: RSA.RsaKey,
                 sender_public: RSA.RsaKey | None = None,
                 expected_context: str | None = None) -> bytes:
    """Check and unwrap a key offer. Returns the session key or raises KeyExchangeError.
 
    If `sender_public` is given, the offer MUST carry a valid signature from that key.
    """
    try:
        context = offer["context"]
        wrapped = base64.b64decode(offer["wrapped_key"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise KeyExchangeError("malformed key offer") from None
    if not isinstance(context, str):
        raise KeyExchangeError("malformed key offer")
    if expected_context is not None and context != expected_context:
        raise KeyExchangeError("key offer is for a different context")
 
    if sender_public is not None:
        try:
            sig = base64.b64decode(offer["signature"], validate=True)
        except (KeyError, TypeError, ValueError):
            raise KeyExchangeError("key offer is not signed") from None
        if not public_key.verify(sender_public, _signed_bytes(wrapped, context), sig):
            raise KeyExchangeError("key offer signature is invalid")
 
    try:
        session_key = public_key.decrypt(recipient_private, wrapped, label=_label(context))
    except (ValueError, TypeError):
        raise KeyExchangeError("could not unwrap the session key") from None
    if len(session_key) != block_cipher.KEY_BYTES:
        raise KeyExchangeError("unwrapped key has the wrong length")
    return session_key
 
 
def fingerprint(key: RSA.RsaKey) -> str:
    """Fingerprint of a public key, for users to compare out of band."""
    return _fingerprint(public_key.export_public(key))
 