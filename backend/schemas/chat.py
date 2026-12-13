import uuid
from datetime import datetime
from pydantic import BaseModel, ConfigDict, Field
from backend.schemas.auth import UserOut

class MessageCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    content: str = Field(min_length=1, max_length=2000)

class MessageOut(BaseModel):
    id: uuid.UUID
    sender_id: uuid.UUID
    content: str
    created_at: datetime

class ConversationOut(BaseModel):
    id: uuid.UUID
    participant: UserOut

class ConversationDetail(ConversationOut):
    messages: list[MessageOut]
