import os
import tempfile
from pathlib import Path

from backend.config import JWT_SECRET_BOOTSTRAP, KEY_STORE_DIR


class KeyManagementError(Exception):
    pass


class KeyManager:
    _KEY_SIZES = {
        "jwt_signing": (32, False),
        "message_hmac": (32, True),
    }

    def __init__(self, storage_dir: str | os.PathLike[str]):
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self._keys: dict[str, bytes] = {}

    def get_or_create_secret_key(
        self, name: str, initial_key: bytes | None = None
    ) -> bytes:
        if name in self._keys:
            return self._keys[name]

        key_size = self._KEY_SIZES.get(name)
        if key_size is None:
            raise KeyManagementError(f"Unsupported security key name: '{name}'.")
        minimum_size, exact_size = key_size
        path = self.storage_dir / f"{name}.key"

        if not path.exists():
            key = initial_key if initial_key is not None else os.urandom(minimum_size)
            self._validate_key(name, key, minimum_size, exact_size)
            descriptor, temporary_path = tempfile.mkstemp(
                prefix=f".{name}-", dir=self.storage_dir
            )
            try:
                with os.fdopen(descriptor, "wb") as key_file:
                    key_file.write(key)
                    key_file.flush()
                    os.fsync(key_file.fileno())
                try:
                    os.link(temporary_path, path)
                except FileExistsError:
                    pass
            finally:
                if os.path.exists(temporary_path):
                    os.unlink(temporary_path)

        key = path.read_bytes()
        self._validate_key(name, key, minimum_size, exact_size, stored=True)
        self._keys[name] = key
        return key

    @staticmethod
    def _validate_key(
        name: str,
        key: bytes,
        minimum_size: int,
        exact_size: bool,
        stored: bool = False,
    ) -> None:
        valid = len(key) == minimum_size if exact_size else len(key) >= minimum_size
        if not valid:
            size_rule = "exactly" if exact_size else "at least"
            source = "Stored key" if stored else "Key"
            raise KeyManagementError(
                f"{source} '{name}' must be {size_rule} {minimum_size} bytes."
            )


def create_application_key_manager() -> KeyManager:
    key_manager = KeyManager(KEY_STORE_DIR)
    jwt_key = JWT_SECRET_BOOTSTRAP.encode("utf-8") if JWT_SECRET_BOOTSTRAP else None
    key_manager.get_or_create_secret_key("jwt_signing", jwt_key)
    key_manager.get_or_create_secret_key("message_hmac")
    return key_manager
