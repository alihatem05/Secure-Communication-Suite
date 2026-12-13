from passlib.context import CryptContext
from getpass import getpass

pwd_context = CryptContext(schemes=["bcrypt"])

password = getpass("Enter password: ")

hashed_password = pwd_context.hash(password)

print("\nGenerated bcrypt hash:")
print(hashed_password)
