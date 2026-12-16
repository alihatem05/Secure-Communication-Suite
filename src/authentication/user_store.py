"""User storage for the authentication module.
 
Users are kept in one JSON file, data/users.json at the repository root, through
`JsonUserStore`. Each user is a `UserRecord`.
"""
import json
import os
import tempfile
import threading
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
 
# <repo root>/data/users.json  (this file is <repo root>/src/authentication/user_store.py)
DEFAULT_USERS_FILE = Path(__file__).resolve().parents[2] / "data" / "users.json"
 
 
# ============================================================================
# User storage
# ============================================================================
# What is stored for each user. Only the password hash is kept, never the password.
 
@dataclass(frozen=True)
class UserRecord:
    user_id: str
    username: str
    password_hash: str
    failed_attempts: int = 0
    locked_until: float = 0.0
    session_version: int = 0      # raised on password change; old tokens stop working
    public_key: str | None = None  # the user's RSA public key (PEM) for message
                                   # signatures, registered after login
 
 
def new_user_id() -> str:
    return str(uuid.uuid4())
 
 
class JsonUserStore:
    """Persistent store in a JSON file (default: data/users.json).
 
    File layout:  {"users": {"<username>": {<UserRecord fields>}, ...}}
 
    Only password hashes are stored, never plaintext passwords. Every write goes to a
    temporary file first and then replaces the real one (os.replace), so a crash in the
    middle of a write cannot leave a half-written users.json behind. The file is re-read
    on every lookup, so two processes using the same file see each other's changes.
    """
 
    def __init__(self, path: str | os.PathLike = DEFAULT_USERS_FILE):
        self.path = Path(path)
        self._lock = threading.Lock()
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._save({})
 
    def _load(self) -> dict[str, dict]:
        text = self.path.read_text(encoding="utf-8").strip()
        if not text:
            return {}
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"user store {self.path} is corrupted: {exc}") from exc
        users = data.get("users") if isinstance(data, dict) else None
        if not isinstance(users, dict):
            raise ValueError(f"user store {self.path} has an unexpected format")
        return users
 
    def _save(self, users: dict[str, dict]) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".users-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"users": users}, fh, indent=2)
                fh.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise
 
    def add(self, record: UserRecord) -> None:
        with self._lock:
            users = self._load()
            if record.username in users:
                raise ValueError(f"user {record.username!r} already exists")
            if any(u["user_id"] == record.user_id for u in users.values()):
                raise ValueError(f"user id {record.user_id!r} already exists")
            users[record.username] = asdict(record)
            self._save(users)
 
    def get(self, username: str) -> UserRecord | None:
        data = self._load().get(username)
        return UserRecord(**data) if data else None
 
    def get_by_id(self, user_id: str) -> UserRecord | None:
        data = next((u for u in self._load().values() if u["user_id"] == user_id), None)
        return UserRecord(**data) if data else None
 
    def update(self, record: UserRecord) -> None:
        with self._lock:
            users = self._load()
            if not any(u["user_id"] == record.user_id for u in users.values()):
                raise ValueError(f"user id {record.user_id!r} does not exist")
            existing = users.get(record.username)
            if existing and existing["user_id"] != record.user_id:
                raise ValueError(f"user {record.username!r} already exists")
            # drop the old entry under any previous username for this user id
            users = {name: u for name, u in users.items() if u["user_id"] != record.user_id}
            users[record.username] = asdict(record)
            self._save(users)
 