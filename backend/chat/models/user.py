from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column
from backend.chat.models.base import ClientBaseModel


class User(ClientBaseModel):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(100))
    password_hash: Mapped[str] = mapped_column(String(255))
