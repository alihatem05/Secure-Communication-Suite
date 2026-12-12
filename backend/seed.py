import asyncio
from datetime import timedelta
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.database import SessionLocal, init_db
from backend.models import Message, User
from backend.models.base import utcnow
from backend.services.auth.password import hash_password
from backend.services.chat.chat_service import get_or_create_conversation
from backend.services.security.provider import get_security_provider

DEMO_USERS = [
    ("alice", "Alice Johnson", "alice123"),
    ("bob", "Bob Smith", "bob123"),
    ("carol", "Carol Davis", "carol123"),
]

DEMO_CHATS = [
    ("alice", "bob", [
        ("alice", "Hey Bob, did you finish the AES module?", 50),
        ("bob", "Almost. Writing the key schedule tests now.", 45),
        ("alice", "Nice. The messaging app is ready for it to plug in.", 40),
        ("bob", "Perfect, I'll send the interface this week.", 35),
    ]),
    ("alice", "carol", [
        ("carol", "Can you review my RSA key generation code?", 120),
        ("alice", "Sure, send it over.", 110),
    ]),
    ("bob", "carol", []),
]


async def seed_if_empty(db: AsyncSession) -> None:
    if (await db.execute(select(func.count()).select_from(User))).scalar_one() > 0:
        return

    users = {u: User(username=u, display_name=n, password_hash=hash_password(p)) for u, n, p in DEMO_USERS}
    db.add_all(users.values())
    await db.commit()

    provider = get_security_provider()
    for name_a, name_b, messages in DEMO_CHATS:
        a, b = users[name_a], users[name_b]
        conversation = await get_or_create_conversation(db, a.id, b.id)
        for sender_name, text, minutes_ago in messages:
            sender = users[sender_name]
            recipient = b if sender is a else a
            db.add(Message(
                conversation_id=conversation.id,
                sender_id=sender.id,
                message_content=provider.protect_message(text, sender_id=sender.id, recipient_id=recipient.id),
                created_at=utcnow() - timedelta(minutes=minutes_ago),
            ))
        await db.commit()


async def main() -> None:
    await init_db()
    async with SessionLocal() as db:
        await seed_if_empty(db)
    print("Database ready.")


if __name__ == "__main__":
    asyncio.run(main())
