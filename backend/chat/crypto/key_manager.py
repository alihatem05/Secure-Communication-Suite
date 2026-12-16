from key_manager import KeyManager

from backend.config import JWT_SECRET_BOOTSTRAP, KEY_STORE_DIR


def create_application_key_manager() -> KeyManager:
    key_manager = KeyManager(KEY_STORE_DIR)
    jwt_bootstrap_key = (
        JWT_SECRET_BOOTSTRAP.encode("utf-8") if JWT_SECRET_BOOTSTRAP else None
    )
    key_manager.get_or_create_secret_key("jwt_signing", jwt_bootstrap_key)
    key_manager.get_or_create_secret_key("message_hmac")
    return key_manager
