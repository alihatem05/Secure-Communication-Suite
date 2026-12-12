import uuid
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.models import Conversation, Message, User
from backend.schemas.auth import UserOut
from backend.schemas.chat import ConversationDetail, ConversationOut, MessageOut
from backend.services.security.provider import get_security_provider


def _message_out(message: Message, conversation: Conversation) -> MessageOut:
    recipient = conversation.other_participant(message.sender_id)
    content = get_security_provider().unprotect_message(
        message.message_content, sender_id=message.sender_id, recipient_id=recipient.id
    )
    return MessageOut(id=message.id, sender_id=message.sender_id, content=content, created_at=message.created_at)


def _conversation_out(conversation: Conversation, user_id: uuid.UUID) -> ConversationOut:
    return ConversationOut(
        id=conversation.id,
        participant=UserOut.model_validate(conversation.other_participant(user_id)),
    )


async def get_or_create_conversation(db: AsyncSession, user_a_id: uuid.UUID, user_b_id: uuid.UUID) -> Conversation:
    p1, p2 = sorted([user_a_id, user_b_id], key=str)
    result = await db.execute(
        select(Conversation).where(Conversation.participant_1_id == p1, Conversation.participant_2_id == p2)
    )
    conversation = result.scalar_one_or_none()
    if conversation is None:
        conversation = Conversation(participant_1_id=p1, participant_2_id=p2)
        db.add(conversation)
        await db.commit()
    return conversation


async def list_conversations(db: AsyncSession, user: User) -> list[ConversationOut]:
    result = await db.execute(
        select(Conversation)
        .where(or_(Conversation.participant_1_id == user.id, Conversation.participant_2_id == user.id))
        .order_by(Conversation.created_at)
    )
    return [_conversation_out(c, user.id) for c in result.scalars().all()]


async def get_user_conversation(db: AsyncSession, conversation_id: uuid.UUID, user: User) -> Conversation | None:
    """Returns the conversation only if `user` is a participant."""
    result = await db.execute(
        select(Conversation).where(
            Conversation.id == conversation_id,
            or_(Conversation.participant_1_id == user.id, Conversation.participant_2_id == user.id),
        )
    )
    return result.scalar_one_or_none()


async def get_conversation_detail(db: AsyncSession, conversation: Conversation, user: User) -> ConversationDetail:
    result = await db.execute(
        select(Message).where(Message.conversation_id == conversation.id).order_by(Message.created_at)
    )
    base = _conversation_out(conversation, user.id)
    return ConversationDetail(
        **base.model_dump(),
        messages=[_message_out(m, conversation) for m in result.scalars().all()],
    )


async def send_message(db: AsyncSession, conversation: Conversation, sender: User, content: str) -> MessageOut:
    recipient = conversation.other_participant(sender.id)
    payload = get_security_provider().protect_message(content, sender_id=sender.id, recipient_id=recipient.id)
    message = Message(conversation_id=conversation.id, sender_id=sender.id, message_content=payload)
    db.add(message)
    await db.commit()
    return _message_out(message, conversation)
