from datetime import datetime
from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    text: str = Field(min_length=1, max_length=2000)
    timestamp: datetime


class IncomingMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    text: str = Field(min_length=1, max_length=2000)
    timestamp: datetime


class EncryptedMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    timestamp: datetime
    encrypted_key: str = Field(min_length=128, max_length=1024)
    nonce: str = Field(min_length=16, max_length=16)
    ciphertext: str = Field(min_length=24, max_length=12000)


class MessageSubmission(BaseModel):
    text: str = Field(min_length=1, max_length=2000)
