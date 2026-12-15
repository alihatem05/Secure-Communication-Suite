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
DATABASE_URL = os.environ.get("DATABASE_URL")
JWT_SECRET = os.environ.get("JWT_SECRET")
ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = int(os.environ.get("JWT_EXPIRY_MINUTES"))
CLIENT_URL = os.environ.get("CLIENT_URL", "http://127.0.0.1:8001").rstrip("/")
SERVER_URL = os.environ.get("SERVER_URL", "http://127.0.0.1:8000").rstrip("/")