"""Shared test helpers.

The server refuses unsigned chat messages, so every test user needs an RSA signing
key. Making a 2048-bit key takes a moment, so each name gets one key for the whole
test run.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from crypto import public_key  # noqa: E402

_KEYS = {}


def user_key(name: str):
    """The same RSA key for `name` every time it is asked for."""
    if name not in _KEYS:
        _KEYS[name] = public_key.generate_keypair()
    return _KEYS[name]


@pytest.fixture(scope="session")
def keys():
    return user_key
