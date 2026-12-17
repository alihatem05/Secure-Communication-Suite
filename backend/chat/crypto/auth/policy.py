MIN_LENGTH = 5
MAX_LENGTH = 20
MIN_DISTINCT_CHARACTERS = 5

COMMON_PASSWORDS = frozenset({
    "123456789012345", "1234567890123456", "12345678901234567890",
    "111111111111111", "000000000000000",
    "passwordpassword", "password1234567", "password12345678", "passwordpassword1",
    "qwertyuiopasdfg", "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "1qaz2wsx3edc4rfv",
    "1q2w3e4r5t6y7u8i", "qazwsxedcrfvtgb", "zaq12wsxcde34rfv",
    "iloveyouiloveyou", "letmeinletmein", "welcomewelcome", "abcdefghijklmno",
    "abcdefghijklmnop", "abc123abc123abc", "changemechangeme", "adminadminadmin",
    "administrator123", "correcthorsebatterystaple", "correct horse battery staple",
    "thequickbrownfox", "the quick brown fox", "trustno1trustno1", "football12345678",
    "baseball12345678", "superman12345678", "princess12345678", "sunshine12345678",
    "monkey1234567890", "dragon1234567890", "secure communication suite",
    "securecommunicationsuite",
})


def password_problems(password: str, username: str | None = None) -> list[str]:
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        problems.append(f"must be at most {MAX_LENGTH} characters")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        problems.append("is a commonly used password")
    if len(set(lowered)) < MIN_DISTINCT_CHARACTERS:
        problems.append("is too repetitive")
    if username and len(username.strip()) >= 3 and username.strip().lower() in lowered:
        problems.append("must not contain the username")
    return problems
