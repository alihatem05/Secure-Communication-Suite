"""Key management: generate, store and load each user's RSA key pair.
 
Storage layout (default: <repo root>/data/keys/):
    <username>.pem      private key, PKCS#8, encrypted with the user's password
                        (scrypt key derivation + AES-256-CBC, done by pycryptodome)
    <username>.pub.pem  public key, plain PEM (safe to share)
 
- The private key is never written to disk unencrypted.
- Usernames are checked before they become file names, so "../x" can't escape the folder.
- Every write goes to a temp file and then replaces the real one (os.replace), so a
  crash mid-write can't leave a half-written key file.
"""
import os
import re
import tempfile
from pathlib import Path
 
from Crypto.PublicKey import RSA
 
from crypto import public_key
from crypto.hashing import fingerprint
 
DEFAULT_KEY_DIR = Path(__file__).resolve().parents[2] / "data" / "keys"
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
PROTECTION = "scryptAndAES256-CBC"
 
 
class KeyManagerError(Exception):
    """Raised for a missing key, a wrong password or a bad username."""
 
 
class KeyManager:
    def __init__(self, key_dir: str | os.PathLike = DEFAULT_KEY_DIR):
        self.key_dir = Path(key_dir)
        self.key_dir.mkdir(parents=True, exist_ok=True)
 
    # ---------------------------------------------------------------- paths
    def _path(self, username: str, suffix: str) -> Path:
        if not isinstance(username, str) or not _SAFE_NAME.match(username) \
                or username in (".", ".."):
            raise KeyManagerError(f"invalid username {username!r}")
        return self.key_dir / f"{username}{suffix}"
 
    def _write_atomic(self, path: Path, data: bytes) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.key_dir, prefix=".key-", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
 
    # ---------------------------------------------------------------- public API
    def has_keys(self, username: str) -> bool:
        return self._path(username, ".pem").exists()
 
    def create_keys(self, username: str, password: str) -> RSA.RsaKey:
        """Generate a new key pair for a user and store it. Refuses to overwrite."""
        if self.has_keys(username):
            raise KeyManagerError(f"keys for {username!r} already exist")
        key = public_key.generate_keypair()
        self._save(username, key, password)
        return key
 
    def load_private_key(self, username: str, password: str) -> RSA.RsaKey:
        """Decrypt and return the user's private key. Wrong password -> KeyManagerError."""
        path = self._path(username, ".pem")
        if not path.exists():
            raise KeyManagerError(f"no keys for {username!r}")
        try:
            return RSA.import_key(path.read_bytes(), passphrase=password)
        except (ValueError, IndexError, TypeError):
            raise KeyManagerError("wrong password or corrupted key file") from None
 
    def load_public_key(self, username: str) -> RSA.RsaKey:
        path = self._path(username, ".pub.pem")
        if not path.exists():
            raise KeyManagerError(f"no public key for {username!r}")
        return public_key.import_public(path.read_bytes())
 
    def public_key_pem(self, username: str) -> bytes:
        return public_key.export_public(self.load_public_key(username))
 
    def fingerprint(self, username: str) -> str:
        """Short fingerprint users can compare to check a public key is genuine."""
        return fingerprint(self.public_key_pem(username))
 
    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        """Re-encrypt the private key under a new password (the key itself stays)."""
        key = self.load_private_key(username, old_password)
        self._save(username, key, new_password)
 
    # ---------------------------------------------------------------- internal
    def _save(self, username: str, key: RSA.RsaKey, password: str) -> None:
        if not password:
            raise KeyManagerError("a password is required to protect the private key")
        private_pem = key.export_key(format="PEM", passphrase=password, pkcs=8,
                                     protection=PROTECTION)
        self._write_atomic(self._path(username, ".pem"), private_pem)
        self._write_atomic(self._path(username, ".pub.pem"), public_key.export_public(key))
 