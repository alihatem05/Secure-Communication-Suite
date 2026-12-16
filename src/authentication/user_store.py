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
        return json.loads(text).get("users", {})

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

    def add(self, record):
        with self._lock:
            users = self._load()
            if record.username in users:
                raise ValueError(f"user {record.username!r} already exists")
            users[record.username] = asdict(record)
            self._save(users)

    def get(self, username):
        data = self._load().get(username)
        return UserRecord(**data) if data else None

    def get_by_id(self, user_id):
        data = next((u for u in self._load().values() if u["user_id"] == user_id), None)
        return UserRecord(**data) if data else None

    def update(self, record):
        with self._lock:
            users = self._load()
            # drop the old entry under any previous username for this user id
            users = {name: u for name, u in users.items() if u["user_id"] != record.user_id}
            users[record.username] = asdict(record)
            self._save(users)
