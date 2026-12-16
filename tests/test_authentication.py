"""Tests for the authentication package (src/authentication).

Run from the repository root:  python -m pytest tests -q
"""
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

# make `src/` importable without installing the package
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from authentication import (AccountLocked, AuthService, InvalidCredentials,  # noqa: E402
                            JsonUserStore, TokenManager, UserExists,
                            WeakPassword, hash_password, password_problems, verify_password)
from authentication import password_utils  # noqa: E402
from authentication.auth_service import InvalidUsername, _b64d, _b64e  # noqa: E402

REAL_ITERATIONS = password_utils.DEFAULT_ITERATIONS   # captured before tests lower it


# ======================================================================
# Shared fixtures
# ======================================================================

SECRET = b"t" * 32
PASSWORD = "purple tiger river 42"          # 21 chars, passes the NIST-style policy
NEW_PASSWORD = "a brand new passphrase"
WRONG_PASSWORD = "not the right passphrase"


@pytest.fixture(autouse=True)
def fast_hashing(monkeypatch):
    """Real code uses 600,000 PBKDF2 iterations; tests use 1,000 so they stay fast."""
    monkeypatch.setattr(password_utils, "DEFAULT_ITERATIONS", 1_000)


class FakeClock:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def auth(clock, tmp_path):
    # a throwaway users.json per test, so the real data/users.json is never touched
    return AuthService(token_secret=SECRET, store=JsonUserStore(tmp_path / "users.json"), clock=clock)


# ======================================================================
# Password hashing
# ======================================================================

def test_hash_verifies_correct_password():
    stored = hash_password(PASSWORD)
    assert verify_password(PASSWORD, stored)


def test_wrong_password_rejected():
    assert not verify_password(WRONG_PASSWORD, hash_password(PASSWORD))


def test_same_password_gets_different_hashes_because_of_salt():
    a, b = hash_password(PASSWORD), hash_password(PASSWORD)
    assert a != b
    assert a.split("$")[2] != b.split("$")[2]


def test_default_iterations_match_owasp():
    assert REAL_ITERATIONS == 600_000
    stored = hash_password(PASSWORD, iterations=REAL_ITERATIONS)   # one real-cost hash
    assert stored.split("$")[1] == "600000"
    assert verify_password(PASSWORD, stored)


def test_stored_format_and_no_plaintext():
    stored = hash_password(PASSWORD)
    algorithm, iterations, salt, digest = stored.split("$")
    assert algorithm == "pbkdf2_sha256" and int(iterations) == password_utils.DEFAULT_ITERATIONS
    assert len(bytes.fromhex(salt)) == 16 and len(bytes.fromhex(digest)) == 32
    assert PASSWORD not in stored


def test_hash_password_refuses_out_of_range_iterations():
    with pytest.raises(ValueError):
        hash_password(PASSWORD, iterations=10)
    with pytest.raises(ValueError):
        hash_password(PASSWORD, iterations=10**9)


def test_tampered_or_garbage_hash_rejected():
    stored = hash_password(PASSWORD)
    tampered = stored[:-1] + ("0" if stored[-1] != "0" else "1")
    assert not verify_password(PASSWORD, tampered)
    assert not verify_password(PASSWORD, "not-a-hash")


@pytest.mark.parametrize("bad", [
    None,                                               # missing record
    12345,                                              # not a string
    "",
    "pbkdf2_sha256$$$",
    "md5$1000$" + "00" * 16 + "$" + "00" * 32,          # other algorithm
    "pbkdf2_sha256$abc$" + "00" * 16 + "$" + "00" * 32,  # non-numeric iterations
    "pbkdf2_sha256$-5$" + "00" * 16 + "$" + "00" * 32,   # negative iterations
    "pbkdf2_sha256$0$" + "00" * 16 + "$" + "00" * 32,    # zero iterations
    "pbkdf2_sha256$10$" + "00" * 16 + "$" + "00" * 32,   # too few iterations
    "pbkdf2_sha256$" + "9" * 30 + "$" + "00" * 16 + "$" + "00" * 32,  # huge, would overflow
    "pbkdf2_sha256$1000$" + "00" * 8 + "$" + "00" * 32,  # salt too short
    "pbkdf2_sha256$1000$" + "00" * 16 + "$" + "00" * 16,  # hash too short
    "pbkdf2_sha256$1000$" + "zz" * 16 + "$" + "00" * 32,  # salt not hex
    "pbkdf2_sha256$1000$" + "00" * 16 + "$" + "00" * 32 + "$extra",
])
def test_malformed_stored_record_returns_false_without_raising(bad):
    assert verify_password(PASSWORD, bad) is False


def test_malformed_stored_record_does_not_crash_login(auth):
    auth.register("jana", PASSWORD)
    user = auth.store.get("jana")
    auth.store.update(replace(user, password_hash="pbkdf2_sha256$" + "9" * 30 + "$xx$yy"))
    with pytest.raises(InvalidCredentials):
        auth.login("jana", PASSWORD)


def test_password_policy_accepts_long_passphrases_without_composition_rules():
    assert password_problems(PASSWORD) == []
    assert password_problems("all lowercase words here") == []       # no uppercase/digit needed
    assert password_problems("NOSPACESORDIGITSATALL") == []


def test_password_policy_minimum_length_is_15():
    assert password_problems("fourteen chars") != []                 # 14 characters
    assert any("at least 15" in p for p in password_problems("Str0ngPass!"))
    assert password_problems("fifteen chars!!") == []                # exactly 15


def test_password_policy_maximum_length():
    assert any("at most" in p for p in password_problems("abcdefgh" * 17))


def test_password_policy_blocklist():
    for common in ["passwordpassword", "123456789012345", "QwertyuiopASDFGH"]:
        assert "is a commonly used password" in password_problems(common)


def test_password_policy_rejects_repetitive_passwords():
    assert "is too repetitive" in password_problems("abababababababab")


def test_password_policy_rejects_username_inside_password():
    assert "must not contain the username" in password_problems("my name is jana okay", "Jana")
    assert password_problems("my name is jana okay", "bob") == []


# ======================================================================
# Password-based login
# ======================================================================

def test_register_and_login(auth):
    user_id = auth.register("jana", PASSWORD)
    token = auth.login("jana", PASSWORD)
    assert auth.verify_token(token) == user_id
    assert auth.token_info(token)["method"] == "password"


def test_duplicate_username_rejected(auth):
    auth.register("jana", PASSWORD)
    with pytest.raises(UserExists):
        auth.register("jana", PASSWORD)


def test_username_is_lowercased_so_case_variants_are_the_same_account(auth):
    user_id = auth.register("  Jana ", PASSWORD)
    assert auth.store.get("jana").user_id == user_id
    with pytest.raises(UserExists):
        auth.register("JANA", PASSWORD)
    assert auth.verify_token(auth.login("JaNa", PASSWORD)) == user_id   # login uses the same rule


@pytest.mark.parametrize("bad", [
    "",                     # empty
    "ab",                   # too short
    "a" * 33,               # too long
    "a" * 500,
    "../evil",              # path characters
    "bob smith",            # space inside
    "\uff41\uff4c\uff49\uff43\uff45",   # full-width look-alike of "alice"
    "\u0430lice",           # Cyrillic "a" look-alike
    "jana!",
    None,                   # not a string
])
def test_invalid_usernames_rejected(auth, bad):
    with pytest.raises(InvalidUsername):
        auth.register(bad, PASSWORD)


def test_valid_usernames_accepted(auth):
    for name in ("abc", "a" * 32, "jana_2026", "ali.hatem", "youssef-w"):
        auth.register(name, PASSWORD)
        assert auth.store.get(name) is not None


def test_login_with_invalid_username_gives_the_normal_error(auth):
    with pytest.raises(InvalidCredentials):
        auth.login("../evil", PASSWORD)
    with pytest.raises(InvalidCredentials):
        auth.login(None, PASSWORD)


def test_change_password_uses_the_same_username_rule(auth):
    auth.register("jana", PASSWORD)
    auth.change_password("JANA", PASSWORD, NEW_PASSWORD)
    assert auth.login("jana", NEW_PASSWORD)


def test_weak_password_rejected(auth):
    with pytest.raises(WeakPassword):
        auth.register("jana", "12345")
    with pytest.raises(WeakPassword):                       # old policy's "strong" password
        auth.register("jana", "Str0ngPass")
    with pytest.raises(WeakPassword):
        auth.register("jana", "passwordpassword")
    with pytest.raises(WeakPassword):
        auth.register("jana", "jana jana jana jana")


def test_wrong_password_and_unknown_user_give_same_error(auth):
    auth.register("jana", PASSWORD)
    with pytest.raises(InvalidCredentials) as wrong_pw:
        auth.login("jana", WRONG_PASSWORD)
    with pytest.raises(InvalidCredentials) as no_user:
        auth.login("nobody", PASSWORD)
    assert str(wrong_pw.value) == str(no_user.value)


def test_lockout_after_five_failures(auth, clock):
    auth.register("jana", PASSWORD)
    for _ in range(4):
        with pytest.raises(InvalidCredentials):
            auth.login("jana", WRONG_PASSWORD)
    with pytest.raises(AccountLocked):
        auth.login("jana", WRONG_PASSWORD)
    with pytest.raises(AccountLocked):          # even the right password is refused while locked
        auth.login("jana", PASSWORD)
    clock.advance(5 * 60 + 1)
    assert auth.verify_token(auth.login("jana", PASSWORD))


def test_success_resets_failure_counter(auth):
    auth.register("jana", PASSWORD)
    for _ in range(4):
        with pytest.raises(InvalidCredentials):
            auth.login("jana", WRONG_PASSWORD)
    auth.login("jana", PASSWORD)
    for _ in range(4):
        with pytest.raises(InvalidCredentials):
            auth.login("jana", WRONG_PASSWORD)


def test_change_password(auth):
    auth.register("jana", PASSWORD)
    with pytest.raises(InvalidCredentials):
        auth.change_password("jana", WRONG_PASSWORD, NEW_PASSWORD)
    with pytest.raises(WeakPassword):
        auth.change_password("jana", PASSWORD, "weak")
    auth.change_password("jana", PASSWORD, NEW_PASSWORD)
    with pytest.raises(InvalidCredentials):
        auth.login("jana", PASSWORD)
    assert auth.login("jana", NEW_PASSWORD)


def test_json_store_persists(tmp_path, clock):
    path = tmp_path / "users.json"
    first = AuthService(token_secret=SECRET, store=JsonUserStore(path), clock=clock)
    user_id = first.register("jana", PASSWORD)
    second = AuthService(token_secret=SECRET, store=JsonUserStore(path), clock=clock)
    assert second.verify_token(second.login("jana", PASSWORD)) == user_id


def test_json_store_file_has_hash_not_password(tmp_path, clock):
    path = tmp_path / "users.json"
    auth = AuthService(token_secret=SECRET, store=JsonUserStore(path), clock=clock)
    auth.register("jana", PASSWORD)
    text = path.read_text(encoding="utf-8")
    assert PASSWORD not in text
    assert json.loads(text)["users"]["jana"]["password_hash"].startswith("pbkdf2_sha256$")


def test_json_store_creates_missing_file(tmp_path):
    path = tmp_path / "nested" / "users.json"
    JsonUserStore(path)
    assert json.loads(path.read_text(encoding="utf-8")) == {"users": {}}


# ======================================================================
# Session tokens
# ======================================================================

def test_token_expires(auth, clock):
    auth.register("jana", PASSWORD)
    token = auth.login("jana", PASSWORD)
    clock.advance(3601)
    assert auth.verify_token(token) is None


def test_tampered_token_rejected(auth):
    auth.register("jana", PASSWORD)
    victim = auth.register("victim", PASSWORD)
    payload_part, signature = auth.login("jana", PASSWORD).split(".")
    forged_payload = _b64d(payload_part).replace(
        auth.token_info(f"{payload_part}.{signature}")["sub"].encode(), victim.encode())
    assert auth.verify_token(f"{_b64e(forged_payload)}.{signature}") is None


def test_token_from_other_secret_rejected(auth, clock):
    user_id = auth.register("jana", PASSWORD)
    other = TokenManager(b"x" * 32, clock=clock)
    assert auth.verify_token(other.issue(user_id, "password")) is None


def test_garbage_token_rejected(auth):
    for bad in ["", "abc", "a.b.c", "....", "a.b"]:
        assert auth.verify_token(bad) is None


def test_logout_revokes_token(auth):
    auth.register("jana", PASSWORD)
    token = auth.login("jana", PASSWORD)
    auth.logout(token)
    assert auth.verify_token(token) is None


def test_short_secret_refused():
    with pytest.raises(ValueError):
        TokenManager(b"short")
