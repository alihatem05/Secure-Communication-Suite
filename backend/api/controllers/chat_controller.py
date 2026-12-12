import uuid
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import get_db
from backend.dependencies.auth import get_current_user
from backend.models import Conversation, User
from backend.schemas.chat import ConversationDetail, ConversationOut, MessageCreate, MessageOut
from backend.services.chat import chat_service

router = APIRouter(prefix="/chats", tags=["chats"])


async def _owned_conversation(chat_id: uuid.UUID, user: User, db: AsyncSession) -> Conversation:
    conversation = await chat_service.get_user_conversation(db, chat_id, user)
    if conversation is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation not found")
    return conversation


@router.get("", response_model=list[ConversationOut])
async def list_chats(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    return await chat_service.list_conversations(db, user)


@router.get("/{chat_id}", response_model=ConversationDetail)
async def get_chat(chat_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    conversation = await _owned_conversation(chat_id, user, db)
    return await chat_service.get_conversation_detail(db, conversation, user)


@router.post("/{chat_id}/messages", response_model=MessageOut, status_code=status.HTTP_201_CREATED)
async def send_message(chat_id: uuid.UUID, payload: MessageCreate, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    conversation = await _owned_conversation(chat_id, user, db)
    return await chat_service.send_message(db, conversation, user, payload.content)
