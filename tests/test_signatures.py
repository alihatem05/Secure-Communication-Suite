"""Tests for signed chat messages (net/client.py): what the signature covers, and
ReplayGuard refusing re-sent, stale and future-dated messages."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crypto import public_key  # noqa: E402
from net.client import (SIG_MAX_AGE, SIG_MAX_CLOCK_SKEW, ReplayGuard,  # noqa: E402
                        sign_message, verify_message)

NOW = 1_800_000_000


@pytest.fixture(scope="module")
def alice_key():
    return public_key.generate_keypair()


class FakeClock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now


def signed(key, body="hi bob", signed_at=NOW, msg_id=None):
    return {"from": "alice", "to": "bob", "body": body,
            **sign_message(key, "alice", "bob", body, msg_id=msg_id, signed_at=signed_at)}


def test_sign_message_adds_random_id_and_timestamp(alice_key):
    a = sign_message(alice_key, "alice", "bob", "hi")
    b = sign_message(alice_key, "alice", "bob", "hi")
    assert len(a["msg_id"]) == 32 and a["msg_id"] != b["msg_id"]
    assert isinstance(a["signed_at"], int)


def test_valid_signed_message_passes(alice_key):
    msg = signed(alice_key)
    assert verify_message(alice_key.publickey(), msg)
    assert ReplayGuard(clock=FakeClock()).check(msg) is None


def test_id_and_timestamp_are_covered_by_the_signature(alice_key):
    msg = signed(alice_key)
    pub = alice_key.publickey()
    assert not verify_message(pub, {**msg, "msg_id": "f" * 32})        # new id, old signature
    assert not verify_message(pub, {**msg, "signed_at": NOW + 60})     # refreshed timestamp
    assert not verify_message(pub, {**msg, "signed_at": str(NOW)})
    old_format = {k: v for k, v in msg.items() if k not in ("msg_id", "signed_at")}
    assert not verify_message(pub, old_format)


def test_replayed_message_rejected(alice_key):
    guard = ReplayGuard(clock=FakeClock())
    msg = signed(alice_key)
    assert guard.check(msg) is None
    assert guard.check(dict(msg)) == "replayed"
    assert guard.check(signed(alice_key)) is None       # a new message is still fine


def test_stale_message_rejected(alice_key):
    guard = ReplayGuard(clock=FakeClock())
    assert guard.check(signed(alice_key, signed_at=NOW - SIG_MAX_AGE - 1)) == "stale"
    assert guard.check(signed(alice_key, signed_at=NOW - SIG_MAX_AGE + 60)) is None


def test_future_message_rejected_but_small_clock_skew_allowed(alice_key):
    guard = ReplayGuard(clock=FakeClock())
    assert guard.check(signed(alice_key, signed_at=NOW + SIG_MAX_CLOCK_SKEW + 1)) == "stale"
    assert guard.check(signed(alice_key, signed_at=NOW + 60)) is None


def test_seen_ids_are_bounded(alice_key):
    guard = ReplayGuard(limit=3, clock=FakeClock())
    for i in range(5):
        assert guard.check(signed(alice_key, body=f"m{i}")) is None
    assert len(guard._seen) == 3


def test_old_ids_are_forgotten_once_their_timestamp_expires(alice_key):
    clock = FakeClock()
    guard = ReplayGuard(clock=clock)
    msg = signed(alice_key)
    assert guard.check(msg) is None
    clock.now += SIG_MAX_AGE + 1
    assert guard.check(signed(alice_key, signed_at=int(clock.now))) is None
    assert msg["msg_id"] not in guard._seen
    assert guard.check(msg) == "stale"                   # still refused, by its timestamp


# ---------------------------------------------------------------- saved to a file

def test_replay_rejected_after_guard_restart(alice_key, tmp_path):
    path = tmp_path / "seen" / "bob.json"
    msg = signed(alice_key)
    assert ReplayGuard(clock=FakeClock(), path=path).check(msg) is None
    assert path.exists()
    restarted = ReplayGuard(clock=FakeClock(), path=path)      # e.g. after a restart
    assert restarted.load_warning is None
    assert restarted.check(dict(msg)) == "replayed"
    assert restarted.check(signed(alice_key)) is None          # new messages still pass


def test_saved_file_holds_ids_and_timestamps_only(alice_key, tmp_path):
    path = tmp_path / "bob.json"
    msg = signed(alice_key, body="secret text")
    ReplayGuard(clock=FakeClock(), path=path).check(msg)
    data = json.loads(path.read_text())
    assert data == {"seen": {msg["msg_id"]: NOW}}
    assert "secret text" not in path.read_text()
    assert not list(tmp_path.glob(".seen-*"))                  # no temp file left behind


def test_old_entries_pruned_when_loaded(alice_key, tmp_path):
    path = tmp_path / "bob.json"
    old, new = "a" * 32, "b" * 32
    path.write_text(json.dumps({"seen": {old: NOW - SIG_MAX_AGE - 10, new: NOW - 60}}))
    guard = ReplayGuard(clock=FakeClock(), path=path)
    assert list(guard._seen) == [new]


def test_limit_enforced_when_loaded(tmp_path):
    path = tmp_path / "bob.json"
    seen = {f"{i:032x}": NOW - 100 + i for i in range(10)}
    path.write_text(json.dumps({"seen": seen}))
    guard = ReplayGuard(limit=3, clock=FakeClock(), path=path)
    assert list(guard._seen) == [f"{i:032x}" for i in (7, 8, 9)]      # newest kept


@pytest.mark.parametrize("content", [
    "not json at all {",
    "[1, 2, 3]",
    '{"seen": "nope"}',
    '{"seen": {"../x": 5}}',
    '{"seen": {"' + "a" * 32 + '": "yesterday"}}',
])
def test_corrupted_file_starts_empty_with_warning(alice_key, tmp_path, content):
    path = tmp_path / "bob.json"
    path.write_text(content)
    guard = ReplayGuard(clock=FakeClock(), path=path)
    assert guard.load_warning and "unreadable" in guard.load_warning
    assert len(guard._seen) == 0
    msg = signed(alice_key)
    assert guard.check(msg) is None                            # keeps working
    assert ReplayGuard(clock=FakeClock(), path=path).check(dict(msg)) == "replayed"


def test_missing_file_starts_empty_without_warning(tmp_path):
    guard = ReplayGuard(clock=FakeClock(), path=tmp_path / "nothing.json")
    assert guard.load_warning is None and len(guard._seen) == 0
