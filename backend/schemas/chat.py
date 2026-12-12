import uuid
from datetime import datetime, timezone
from typing import Annotated
from pydantic import AfterValidator, BaseModel, StringConstraints
from backend.schemas.auth import UserOut

def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value

UTCDateTime = Annotated[datetime, AfterValidator(_as_utc)]

class MessageCreate(BaseModel):
    content: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]

class MessageOut(BaseModel):
    id: uuid.UUID
    sender_id: uuid.UUID
    content: str
    created_at: UTCDateTime

class ConversationOut(BaseModel):
    id: uuid.UUID
    participant: UserOut

class ConversationDetail(ConversationOut):
    messages: list[MessageOut]
