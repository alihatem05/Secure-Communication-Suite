import uuid
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"])

for i in range(10):
    _id = uuid.UUID

    print(f"""{i} - ID: {_id}""")
