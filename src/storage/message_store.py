"""Message storage: chat messages in SQLite, bodies encrypted at rest.
 
- Each body is encrypted with AES-256-GCM under a *storage key* that is separate from
  every session key, so the database file alone reveals no message text.
- The sender, recipient and time go into the associated data, so moving an encrypted
  body to another row (e.g. to make it look like it came from someone else) is detected.
- Sender and recipient names stay in clear so the server can look messages up.
- A signed message also keeps its msg_id and signed_at (from the sender's signature),
  so the recipient can still check the signature and replays after offline delivery.
  The same msg_id from the same sender is refused a second time (DuplicateMessageId).
- The storage key lives in its own file (data/storage.key by default), created on
  first run. Keep it off any backup that also holds the database.
"""
import logging
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
 
from crypto import block_cipher
 
DEFAULT_DB_FILE = Path(__file__).resolve().parents[2] / "data" / "messages.db"
DEFAULT_KEY_FILE = Path(__file__).resolve().parents[2] / "data" / "storage.key"

log = logging.getLogger("storage.message_store")
 
 
class MessageStoreError(Exception):
    """A stored message could not be decrypted (wrong key, or the row was tampered with)."""


class DuplicateMessageId(ValueError):
    """This sender already stored a message with this msg_id (a resent signed message)."""
 
 
def load_or_create_storage_key(path: str | os.PathLike = DEFAULT_KEY_FILE) -> bytes:
    """Read the 32-byte storage key, or create it (owner-only permissions) if missing."""
    path = Path(path)
    if path.exists():
        key = path.read_bytes()
        if len(key) != block_cipher.KEY_BYTES:
            raise MessageStoreError(f"storage key file {path} has the wrong length")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = block_cipher.generate_key()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".key-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    return key
 
 
def _aad(sender: str, recipient: str, created_at: float) -> bytes:
    return f"stored-msg|{sender}|{recipient}|{created_at!r}".encode("utf-8")
 
 
class MessageStore:
    """Thread-safe store. One SQLite connection, guarded by a lock."""
 
    def __init__(self, key: bytes, db_path: str | os.PathLike = DEFAULT_DB_FILE):
        if len(key) != block_cipher.KEY_BYTES:
            raise ValueError("storage key must be 32 bytes")
        self._key = key
        if str(db_path) != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender     TEXT NOT NULL,
                    recipient  TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    body       BLOB NOT NULL,      -- nonce + tag + AES-GCM ciphertext
                    signature  TEXT,               -- sender's RSA-PSS signature (base64) or NULL
                    delivered  INTEGER NOT NULL DEFAULT 0,
                    msg_id     TEXT,               -- sender's random id (signed) or NULL
                    signed_at  INTEGER             -- when the sender signed it, or NULL
                )""")
            # a messages.db made before msg_id/signed_at existed gets the new columns
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(messages)")}
            for name, sql_type in (("msg_id", "TEXT"), ("signed_at", "INTEGER")):
                if name not in columns:
                    self._db.execute(f"ALTER TABLE messages ADD COLUMN {name} {sql_type}")
            self._db.execute("CREATE INDEX IF NOT EXISTS messages_sender_msg_id "
                             "ON messages (sender, msg_id)")
 
    def save(self, sender: str, recipient: str, body: str,
             signature: str | None = None, msg_id: str | None = None,
             signed_at: int | None = None) -> dict:
        """Encrypt and store a message. Returns it as a dict (with its new id).

        Raises DuplicateMessageId if this sender already stored this msg_id."""
        created_at = time.time()
        blob = block_cipher.encrypt(self._key, body.encode("utf-8"),
                                    _aad(sender, recipient, created_at))
        with self._lock, self._db:
            if msg_id is not None and self._db.execute(
                    "SELECT 1 FROM messages WHERE sender = ? AND msg_id = ?",
                    (sender, msg_id)).fetchone():
                raise DuplicateMessageId(f"message id {msg_id} was already sent")
            cur = self._db.execute(
                "INSERT INTO messages (sender, recipient, created_at, body, signature, "
                "msg_id, signed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sender, recipient, created_at, blob, signature, msg_id, signed_at))
        return {"id": cur.lastrowid, "from": sender, "to": recipient, "body": body,
                "sent_at": created_at, "signature": signature,
                "msg_id": msg_id, "signed_at": signed_at}
 
    def _row_to_dict(self, row) -> dict:
        row_id, sender, recipient, created_at, blob, signature, msg_id, signed_at = row
        try:
            body = block_cipher.decrypt(self._key, blob, _aad(sender, recipient, created_at))
        except ValueError:
            raise MessageStoreError(f"message {row_id} failed to decrypt") from None
        return {"id": row_id, "from": sender, "to": recipient,
                "body": body.decode("utf-8"), "sent_at": created_at, "signature": signature,
                "msg_id": msg_id, "signed_at": signed_at}

    _COLUMNS = "id, sender, recipient, created_at, body, signature, msg_id, signed_at"
 
    def get(self, msg_id: int) -> dict | None:
        with self._lock:
            row = self._db.execute(f"SELECT {self._COLUMNS} FROM messages WHERE id = ?",
                                   (msg_id,)).fetchone()
        return self._row_to_dict(row) if row else None
 
    def pending_for(self, recipient: str, skip_unreadable: bool = False) -> list[dict]:
        """Messages for `recipient` not yet delivered, oldest first.

        With skip_unreadable, a row that fails to decrypt is logged and left out
        instead of raising, so one bad row can't block every other message."""
        with self._lock:
            rows = self._db.execute(
                f"SELECT {self._COLUMNS} FROM messages WHERE recipient = ? AND delivered = 0 "
                "ORDER BY id", (recipient,)).fetchall()
        result = []
        for row in rows:
            try:
                result.append(self._row_to_dict(row))
            except MessageStoreError as exc:
                if not skip_unreadable:
                    raise
                log.error("skipping a stored message: %s", exc)
        return result
 
    def conversation(self, user_a: str, user_b: str) -> list[dict]:
        """All messages between two users, oldest first."""
        with self._lock:
            rows = self._db.execute(
                f"SELECT {self._COLUMNS} FROM messages WHERE (sender = ? AND recipient = ?) "
                "OR (sender = ? AND recipient = ?) ORDER BY id",
                (user_a, user_b, user_b, user_a)).fetchall()
        return [self._row_to_dict(r) for r in rows]
 
    def mark_delivered(self, msg_id: int) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE messages SET delivered = 1 WHERE id = ?", (msg_id,))

    def claim_delivery(self, msg_id: int) -> bool:
        """Mark a message delivered if it wasn't yet. True if this call claimed it."""
        with self._lock, self._db:
            cur = self._db.execute(
                "UPDATE messages SET delivered = 1 WHERE id = ? AND delivered = 0", (msg_id,))
        return cur.rowcount == 1

    def release_delivery(self, msg_id: int) -> None:
        """Undo claim_delivery after a failed send, so the message is sent again later."""
        with self._lock, self._db:
            self._db.execute("UPDATE messages SET delivered = 0 WHERE id = ?", (msg_id,))
 
    def close(self) -> None:
        with self._lock:
            self._db.close()
 
