"""Tests for storage/message_store.py: encrypted-at-rest SQLite storage."""
import sqlite3
import sys
from pathlib import Path
 
import pytest
 
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
 
from crypto import block_cipher  # noqa: E402
from storage.message_store import (MessageStore, MessageStoreError,  # noqa: E402
                                   load_or_create_storage_key)
 
 
@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "messages.db"
 
 
def test_save_and_read_back(db_path):
    store = MessageStore(block_cipher.generate_key(), db_path)
    saved = store.save("alice", "bob", "meet at noon", signature="c2ln")
    got = store.get(saved["id"])
    assert got["body"] == "meet at noon"
    assert got["from"] == "alice" and got["to"] == "bob" and got["signature"] == "c2ln"
 
 
def test_signature_fields_kept_for_offline_delivery(db_path):
    store = MessageStore(block_cipher.generate_key(), db_path)
    saved = store.save("alice", "bob", "hi", signature="c2ln", msg_id="ab" * 16,
                       signed_at=1_800_000_000)
    got = store.pending_for("bob")[0]
    assert got["id"] == saved["id"]
    assert got["msg_id"] == "ab" * 16 and got["signed_at"] == 1_800_000_000


def test_old_database_gets_the_new_columns(db_path):
    db = sqlite3.connect(db_path)                    # a messages.db from before the change
    db.execute("""CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  sender TEXT NOT NULL, recipient TEXT NOT NULL, created_at REAL NOT NULL,
                  body BLOB NOT NULL, signature TEXT, delivered INTEGER NOT NULL DEFAULT 0)""")
    db.commit()
    db.close()
    store = MessageStore(block_cipher.generate_key(), db_path)
    saved = store.save("alice", "bob", "hello", msg_id="cd" * 16, signed_at=5)
    assert store.get(saved["id"])["msg_id"] == "cd" * 16


def test_body_not_stored_in_plaintext(db_path):
    store = MessageStore(block_cipher.generate_key(), db_path)
    store.save("alice", "bob", "the launch code is 0000")
    store.close()
    assert b"launch code" not in db_path.read_bytes()
 
 
def test_pending_and_delivered(db_path):
    store = MessageStore(block_cipher.generate_key(), db_path)
    m1 = store.save("alice", "bob", "one")
    store.save("alice", "bob", "two")
    store.save("bob", "alice", "reply")
    assert [m["body"] for m in store.pending_for("bob")] == ["one", "two"]
    store.mark_delivered(m1["id"])
    assert [m["body"] for m in store.pending_for("bob")] == ["two"]
    assert [m["body"] for m in store.conversation("alice", "bob")] == ["one", "two", "reply"]
 
 
def test_wrong_key_cannot_read(db_path):
    saved = MessageStore(block_cipher.generate_key(), db_path).save("alice", "bob", "hi")
    other = MessageStore(block_cipher.generate_key(), db_path)
    with pytest.raises(MessageStoreError):
        other.get(saved["id"])
 
 
def test_changing_sender_in_db_is_detected(db_path):
    store = MessageStore(block_cipher.generate_key(), db_path)
    saved = store.save("alice", "bob", "I owe you 5")
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE messages SET sender = 'mallory' WHERE id = ?", (saved["id"],))
    with pytest.raises(MessageStoreError):
        store.get(saved["id"])
 
 
def test_storage_key_file(tmp_path):
    path = tmp_path / "keys" / "storage.key"
    key = load_or_create_storage_key(path)
    assert len(key) == 32
    assert load_or_create_storage_key(path) == key          # same key on next start
    path.write_bytes(b"short")
    with pytest.raises(MessageStoreError):
        load_or_create_storage_key(path)
 
 
def test_rejects_bad_key_length(db_path):
    with pytest.raises(ValueError):
        MessageStore(b"short", db_path)
 