import os
from pathlib import Path
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BACKEND_DIR.parent

load_dotenv(BACKEND_DIR / ".env")

FRONTEND_DIR = PROJECT_DIR / "frontend"
LOGIN_PAGE_DIR = FRONTEND_DIR / "login"
CLIENT_PAGE_DIR = FRONTEND_DIR / "client"
SERVER_PAGE_DIR = FRONTEND_DIR / "server"
SERVER_DATABASE_URL = os.environ.get("SERVER_DATABASE_URL")
CLIENT_DATABASE_URL = os.environ.get("CLIENT_DATABASE_URL")
SERVER_TCP_HOST = os.environ.get("SERVER_TCP_HOST", "127.0.0.1")
SERVER_TCP_PORT = int(os.environ.get("SERVER_TCP_PORT", "9000"))
TLS_CERT_FILE = Path(os.environ["TLS_CERT_FILE"]).resolve() if os.environ.get("TLS_CERT_FILE") else None
TLS_KEY_FILE = Path(os.environ["TLS_KEY_FILE"]).resolve() if os.environ.get("TLS_KEY_FILE") else None
TLS_CA_FILE = Path(os.environ["TLS_CA_FILE"]).resolve() if os.environ.get("TLS_CA_FILE") else None
TLS_SERVER_NAME = os.environ.get("TLS_SERVER_NAME")
KEY_STORE_DIR = Path(os.environ.get("KEY_STORE_DIR", str(BACKEND_DIR / "keystore"))).resolve()
JWT_SECRET_BOOTSTRAP = os.environ.get("JWT_SECRET")
MESSAGE_STORAGE_KEY = os.environ.get("MESSAGE_STORAGE_KEY")
ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = int(os.environ.get("JWT_EXPIRY_MINUTES"))
CLIENT_URL = os.environ.get("CLIENT_URL").rstrip("/")
SERVER_URL = os.environ.get("SERVER_URL").rstrip("/")