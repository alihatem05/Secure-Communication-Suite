# Secure Communication Suite (Messaging MVP)

One-to-one messaging web app for the CSE461 project. Messages are stored as plaintext for now; all message handling goes through a `SecurityProvider` so the cryptography modules can be plugged in later.

**Stack:** FastAPI + async SQLAlchemy + SQLite (backend) · React + Vite + React Query + Zustand (frontend)

## Structure

```
backend/
  api/controllers/      auth + chat routes
  dependencies/auth.py  JWT bearer guard
  models/               User, Conversation, Message
  schemas/              Pydantic request/response models
  services/
    auth/               JWT, bcrypt, authenticate_user (swap for the Authentication Module)
    chat/               messaging logic, conversation access checks
    security/provider.py  SecurityProvider + PlaintextSecurityProvider
  config.py  database.py  seed.py  server.py
frontend/src/
  api/  hooks/  stores/  lib/
  pages/ login, mainPage, sidebar, chatPage, chatMessage
```

## Run locally (Windows PowerShell)

Requires Python 3.10+ and Node.js.

```powershell
# 1. Backend (from the project root)
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
copy backend\.env.example backend\.env      # then set JWT_SECRET
python -m uvicorn backend.server:app --reload --port 8000

# 2. Frontend (new terminal)
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. The SQLite database (`backend/app.db`) is created and seeded automatically on first start. To reset it, stop the server and delete `backend/app.db`.

## Demo accounts

| Username | Password   |
| -------- | ---------- |
| alice    | alice123   |
| bob      | bob123     |
| carol    | carol123   |

Seeded conversations: Alice–Bob (with messages), Alice–Carol (with messages), Bob–Carol (empty). Log in as two users in two browsers (or one normal + one private window) to chat live; the open chat polls every 3 seconds.

## API

All routes are under `/api`. Protected routes need `Authorization: Bearer <token>`.

| Method | Path                        | Behavior                                              |
| ------ | --------------------------- | ----------------------------------------------------- |
| POST   | `/auth/login`               | Verify credentials, return JWT + user                 |
| GET    | `/chats`                    | The current user's conversations                      |
| GET    | `/chats/{id}`               | One conversation with messages (404 if not a member)  |
| POST   | `/chats/{id}/messages`      | Send a message (1-2000 chars, 404 if not a member)    |

## Plugging in the cryptography modules

1. Subclass `SecurityProvider` in `backend/services/security/provider.py` (e.g. `CryptographicSecurityProvider`).
2. `protect_message(plaintext, sender_id=..., recipient_id=...)` returns the string stored in `Message.message_content`. Serialize the ciphertext and its metadata (wrapped AES key, IV, hash) into it, for example as JSON.
3. `unprotect_message(payload, sender_id=..., recipient_id=...)` reverses it.
4. Return the new provider from `get_security_provider()`. Nothing else changes.

To replace login with the Authentication Module, reimplement `authenticate_user` in `backend/services/auth/auth_service.py`.

## Notes

- Auth uses JWT bearer tokens (bcrypt password hashes), not cookie sessions, so CSRF protection is not needed. Logout clears the token in the browser.
- Set a strong `JWT_SECRET` in `backend/.env` for anything beyond local development.
