from datetime import datetime
from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    recipient: str = Field(min_length=1, max_length=50)
    text: str = Field(min_length=1, max_length=2000)
    timestamp: datetime


class IncomingMessage(BaseModel):
    id: str = Field(min_length=1, max_length=100)
    sender: str = Field(min_length=1, max_length=40)
    recipient: str = Field(min_length=1, max_length=50)
    text: str = Field(min_length=1, max_length=2000)
    timestamp: datetime


class MessageSubmission(BaseModel):
    recipient: str = Field(min_length=1, max_length=50)
    text: str = Field(min_length=1, max_length=2000)
