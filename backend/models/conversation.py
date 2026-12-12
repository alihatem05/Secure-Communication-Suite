import uuid
from sqlalchemy import ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.models.base import BaseModel
from backend.models.user import User

class Conversation(BaseModel):
    __tablename__ = "conversations"
    __table_args__ = (UniqueConstraint("participant_1_id", "participant_2_id"),)

    participant_1_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    participant_2_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)

    participant_1: Mapped[User] = relationship(foreign_keys=[participant_1_id], lazy="selectin")
    participant_2: Mapped[User] = relationship(foreign_keys=[participant_2_id], lazy="selectin")

    def other_participant(self, user_id: uuid.UUID) -> User:
        return self.participant_2 if self.participant_1_id == user_id else self.participant_1
