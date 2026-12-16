import os
import json
import time
import base64
import hashlib
from typing import Dict, Optional, Tuple

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA, ECC
from Crypto.Protocol.KDF import PBKDF2, HKDF
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes


class KeyManagementError(Exception):
    pass


class KeyManager:
    AES_KEY_SIZE = 16
    RSA_KEY_SIZE = 2048
    ECC_CURVE = "P-256"
    PBKDF2_ITERATIONS = 200_000
    DEFAULT_TTL_SECONDS = 3600

    def __init__(self, storage_dir: str = "keystore"):
        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)
        self.registry_path = os.path.join(self.storage_dir, "key_registry.json")
        self._active_session_keys: Dict[str, bytearray] = {}
        self._load_registry()

    def generate_aes128_key(
        self, owner: str, ttl_seconds: int = DEFAULT_TTL_SECONDS
    ) -> Tuple[str, bytes]:
        raw_key = get_random_bytes(self.AES_KEY_SIZE)
        key_id = self._register_symmetric_key(raw_key, owner, ttl_seconds)
        return key_id, raw_key

    def _register_symmetric_key(
        self, raw_key: bytes, owner: str, ttl_seconds: int
    ) -> str:
        if len(raw_key) != self.AES_KEY_SIZE:
            raise KeyManagementError(
                f"Invalid AES-128 key length: expected 16 bytes, got {len(raw_key)}."
            )
        key_id = hashlib.sha256(raw_key + get_random_bytes(8)).hexdigest()[:16]
        now = int(time.time())

        self._active_session_keys[key_id] = bytearray(raw_key)
        self.registry["symmetric_keys"][key_id] = {
            "owner": owner,
            "algorithm": "AES-128",
            "key_size_bytes": self.AES_KEY_SIZE,
            "created_at": now,
            "expires_at": now + ttl_seconds,
            "revoked": False,
            "wrapped_storage": None,
        }
        self._save_registry()
        return key_id

    def generate_rsa_keypair(self, user_id: str, passphrase: str) -> bytes:
        self._validate_passphrase(passphrase)
        key = RSA.generate(self.RSA_KEY_SIZE)

        encrypted_priv_pem = key.export_key(
            format="PEM",
            passphrase=passphrase,
            pkcs=8,
            protection="scryptAndAES128-CBC",
        )
        pub_pem = key.publickey().export_key(format="PEM")
        self._write_user_keys(user_id, "RSA-2048", pub_pem, encrypted_priv_pem)
        return pub_pem

    def generate_ecc_keypair(self, user_id: str, passphrase: str) -> bytes:
        self._validate_passphrase(passphrase)
        key = ECC.generate(curve=self.ECC_CURVE)

        encrypted_priv_pem = key.export_key(
            format="PEM",
            passphrase=passphrase,
            use_pkcs8=True,
            protection="scryptAndAES128-CBC",
        ).encode("utf-8")
        pub_pem = key.public_key().export_key(format="PEM").encode("utf-8")
        self._write_user_keys(user_id, f"ECC-{self.ECC_CURVE}", pub_pem, encrypted_priv_pem)
        return pub_pem

    def load_public_key(self, user_id: str) -> bytes:
        user_meta = self.registry["users"].get(user_id)
        if not user_meta or not os.path.exists(user_meta["public_key_path"]):
            raise KeyManagementError(f"Public key for user '{user_id}' not found.")
        with open(user_meta["public_key_path"], "rb") as f:
            return f.read()

    def load_private_key(self, user_id: str, passphrase: str):
        user_meta = self.registry["users"].get(user_id)
        if not user_meta or not os.path.exists(user_meta["private_key_path"]):
            raise KeyManagementError(f"Private key for user '{user_id}' not found.")

        with open(user_meta["private_key_path"], "rb") as f:
            encrypted_pem = f.read()

        try:
            if user_meta["algorithm"].startswith("RSA"):
                return RSA.import_key(encrypted_pem, passphrase=passphrase)
            return ECC.import_key(encrypted_pem, passphrase=passphrase)
        except (ValueError, IndexError) as exc:
            raise KeyManagementError(
                "Invalid passphrase or corrupted private key file."
            ) from exc

    def store_symmetric_key(
        self, key_id: str, raw_key: bytes, master_passphrase: str
    ) -> None:
        if len(raw_key) != self.AES_KEY_SIZE:
            raise KeyManagementError(
                f"Expected 16-byte AES-128 key, got {len(raw_key)} bytes."
            )
        if key_id not in self.registry["symmetric_keys"]:
            raise KeyManagementError(f"Unknown key_id: '{key_id}'.")

        salt = get_random_bytes(16)
        kek = PBKDF2(
            master_passphrase,
            salt,
            dkLen=self.AES_KEY_SIZE,
            count=self.PBKDF2_ITERATIONS,
            hmac_hash_module=SHA256,
        )

        cipher = AES.new(kek, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(raw_key)

        self.registry["symmetric_keys"][key_id]["wrapped_storage"] = {
            "salt": base64.b64encode(salt).decode("utf-8"),
            "nonce": base64.b64encode(cipher.nonce).decode("utf-8"),
            "tag": base64.b64encode(tag).decode("utf-8"),
            "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        }
        self._save_registry()

    def retrieve_symmetric_key(
        self, key_id: str, master_passphrase: Optional[str] = None
    ) -> bytes:
        meta = self.registry["symmetric_keys"].get(key_id)
        if not meta:
            raise KeyManagementError(f"Key ID '{key_id}' not found.")
        if meta["revoked"]:
            raise KeyManagementError(f"Key ID '{key_id}' has been revoked.")
        if int(time.time()) > meta["expires_at"]:
            raise KeyManagementError(f"Key ID '{key_id}' has expired.")

        if key_id in self._active_session_keys:
            return bytes(self._active_session_keys[key_id])

        wrapped = meta.get("wrapped_storage")
        if not wrapped or not master_passphrase:
            raise KeyManagementError(
                "Key is not in active memory and no master_passphrase was provided."
            )

        salt = base64.b64decode(wrapped["salt"])
        nonce = base64.b64decode(wrapped["nonce"])
        tag = base64.b64decode(wrapped["tag"])
        ciphertext = base64.b64decode(wrapped["ciphertext"])

        kek = PBKDF2(
            master_passphrase,
            salt,
            dkLen=self.AES_KEY_SIZE,
            count=self.PBKDF2_ITERATIONS,
            hmac_hash_module=SHA256,
        )

        try:
            cipher = AES.new(kek, AES.MODE_EAX, nonce=nonce)
            raw_key = cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise KeyManagementError(
                "Decryption failed: wrong passphrase or tampered keystore."
            ) from exc

        self._active_session_keys[key_id] = bytearray(raw_key)
        return raw_key

    def wrap_aes_key_rsa(self, aes_key: bytes, recipient_public_pem: bytes) -> bytes:
        if len(aes_key) != self.AES_KEY_SIZE:
            raise KeyManagementError("Only 16-byte AES-128 keys are supported.")
        recipient_key = RSA.import_key(recipient_public_pem)
        cipher_rsa = PKCS1_OAEP.new(recipient_key, hashAlgo=SHA256)
        return cipher_rsa.encrypt(aes_key)

    def unwrap_aes_key_rsa(
        self,
        wrapped_key: bytes,
        recipient_id: str,
        passphrase: str,
        owner: str = "rsa_session",
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> Tuple[str, bytes]:
        priv_key = self.load_private_key(recipient_id, passphrase)
        cipher_rsa = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256)
        try:
            raw_key = cipher_rsa.decrypt(wrapped_key)
        except ValueError as exc:
            raise KeyManagementError(
                "RSA key unwrapping failed: integrity check or key mismatch."
            ) from exc

        key_id = self._register_symmetric_key(raw_key, owner, ttl_seconds)
        return key_id, raw_key

    def derive_shared_aes_key_ecdh(
        self,
        local_user_id: str,
        local_passphrase: str,
        peer_public_pem: bytes,
        salt: Optional[bytes] = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> Tuple[str, bytes, bytes]:
        local_priv = self.load_private_key(local_user_id, local_passphrase)
        peer_pub = ECC.import_key(peer_public_pem)

        if not isinstance(local_priv, ECC.EccKey) or not isinstance(peer_pub, ECC.EccKey):
            raise KeyManagementError("Both keys must be ECC keys for ECDH exchange.")

        shared_point = peer_pub.pointQ * local_priv.d
        shared_secret = int(shared_point.x).to_bytes(32, byteorder="big")

        used_salt = salt if salt is not None else get_random_bytes(16)
        raw_key = HKDF(
            master=shared_secret,
            key_len=self.AES_KEY_SIZE,
            salt=used_salt,
            hashmod=SHA256,
            context=b"CSE461-AES128-SessionKey",
        )

        key_id = self._register_symmetric_key(
            raw_key, owner=f"ecdh_{local_user_id}", ttl_seconds=ttl_seconds
        )
        return key_id, raw_key, used_salt

    def rotate_aes_key(
        self, old_key_id: str, owner: str, ttl_seconds: int = DEFAULT_TTL_SECONDS
    ) -> Tuple[str, bytes]:
        self.revoke_key(old_key_id)
        return self.generate_aes128_key(owner=owner, ttl_seconds=ttl_seconds)

    def revoke_key(self, key_id: str) -> None:
        if key_id in self._active_session_keys:
            buf = self._active_session_keys.pop(key_id)
            for i in range(len(buf)):
                buf[i] = 0

        if key_id in self.registry["symmetric_keys"]:
            self.registry["symmetric_keys"][key_id]["revoked"] = True
            self.registry["symmetric_keys"][key_id]["wrapped_storage"] = None
            self._save_registry()

    def get_key_metadata(self, key_id: str) -> dict:
        meta = self.registry["symmetric_keys"].get(key_id)
        if not meta:
            raise KeyManagementError(f"Key ID '{key_id}' not found.")
        return {
            "key_id": key_id,
            "owner": meta["owner"],
            "algorithm": meta["algorithm"],
            "key_size_bits": meta["key_size_bytes"] * 8,
            "created_at": meta["created_at"],
            "expires_at": meta["expires_at"],
            "revoked": meta["revoked"],
            "stored_encrypted_on_disk": meta["wrapped_storage"] is not None,
        }

    def _validate_passphrase(self, passphrase: str) -> None:
        if not passphrase or len(passphrase) < 8:
            raise KeyManagementError("Passphrase must be at least 8 characters long.")

    def _write_user_keys(
        self, user_id: str, algorithm: str, pub_pem: bytes, encrypted_priv_pem: bytes
    ) -> None:
        pub_path = os.path.join(self.storage_dir, f"{user_id}_public.pem")
        priv_path = os.path.join(self.storage_dir, f"{user_id}_private.pem")

        with open(pub_path, "wb") as f:
            f.write(pub_pem)
        with open(priv_path, "wb") as f:
            f.write(encrypted_priv_pem)
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass

        self.registry["users"][user_id] = {
            "algorithm": algorithm,
            "public_key_path": pub_path,
            "private_key_path": priv_path,
            "created_at": int(time.time()),
        }
        self._save_registry()

    def _load_registry(self) -> None:
        if os.path.exists(self.registry_path):
            with open(self.registry_path, "r", encoding="utf-8") as f:
                self.registry = json.load(f)
        else:
            self.registry = {"users": {}, "symmetric_keys": {}}

    def _save_registry(self) -> None:
        with open(self.registry_path, "w", encoding="utf-8") as f:
            json.dump(self.registry, f, indent=2)