import uuid
from abc import ABC, abstractmethod


class SecurityProvider(ABC):
    @abstractmethod
    def protect_message(self, plaintext: str, *, sender_id: uuid.UUID, recipient_id: uuid.UUID) -> str:
        """Turn plaintext into the payload that is stored."""

    @abstractmethod
    def unprotect_message(self, payload: str, *, sender_id: uuid.UUID, recipient_id: uuid.UUID) -> str:
        """Recover plaintext from a stored payload."""


class PlaintextSecurityProvider(SecurityProvider):
    def protect_message(self, plaintext: str, *, sender_id: uuid.UUID, recipient_id: uuid.UUID) -> str:
        return plaintext

    def unprotect_message(self, payload: str, *, sender_id: uuid.UUID, recipient_id: uuid.UUID) -> str:
        return payload


_provider: SecurityProvider = PlaintextSecurityProvider()


def get_security_provider() -> SecurityProvider:
    return _provider
