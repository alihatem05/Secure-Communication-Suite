from datetime import datetime
from pydantic import BaseModel, Field, field_validator


class ChatMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    timestamp: datetime
    text: str = Field(min_length=1, max_length=2000)

    @field_validator("timestamp")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Message timestamps must include a timezone.")
        return value


class MessageSubmission(ChatMessage):
    pass


class EncryptedMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    timestamp: datetime
    encrypted_key: str = Field(min_length=128, max_length=1024)
    nonce: str = Field(min_length=16, max_length=16)
    ciphertext: str = Field(min_length=24, max_length=24000)
