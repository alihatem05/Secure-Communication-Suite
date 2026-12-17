# Secure Communication Suite

A local two-service chat system built with FastAPI, SQLite, raw TCP, browser WebSockets, PBKDF2-HMAC-SHA256 password hashes, JWTs, and AES-GCM/RSA-OAEP protected messages.

## Overview

The suite separates identity from message delivery:

- The **client service** owns browser login and user credentials.
- The **server service** receives authenticated application messages, stores history, and broadcasts it to inbox browsers.
- The browser uses HTTP for login and sending, TCP for client-to-server delivery, and WebSocket for live inbox updates.

```text
Login browser -> Client HTTP API (:8001)
                       |
                       | JWT for HTTP authorization
                       v
Client chat page -> Client HTTP API -> TCP socket (:9000) -> Server service (:8000)
                                                                   |
                                                                   v
                                                     SQLite history + WebSocket inbox
```

## Features

- Local username/password login with PBKDF2-HMAC-SHA256 password hashes and strength checks for new seed credentials
- Automatic migration of existing bcrypt password hashes after a successful login
- JWT-based authorization for client HTTP endpoints
- Persistent JWT signing and HMAC keys
- Per-user, reconnectable TCP connections
- Length-prefixed UTF-8 JSON transport
- AES-256-GCM message encryption and authenticated decryption
- RSA-3072 OAEP/SHA-256 wrapping of per-message AES keys
- HMAC-SHA-256 integrity verification of encrypted message envelopes
- Persistent server RSA keypair and public-key distribution endpoint
- Persistent server-side message history
- Live server inbox updates over WebSocket
- Separate client and server SQLite databases
- Static HTML, CSS, and JavaScript frontends

## Technology

- Python and FastAPI
- Uvicorn
- SQLAlchemy async with `aiosqlite`
- Pydantic
- Python's standard-library `hashlib` and `hmac` for password hashing
- `cryptography` for AES-GCM and RSA-OAEP
- `bcrypt` for verifying and migrating existing bcrypt hashes
- `python-jose`
- Python `asyncio`
- SQLite
- Browser JavaScript and WebSocket

## Project layout

```text
backend/
  config.py
  database.py
  chat/
    client.py
    server.py
    client_tcp.py
    server_tcp.py
    api/controllers/
    crypto/
      aes.py
      envelope.py
      rsa.py
      hashing.py
      key_manager.py
      auth/
        auth_service.py
        jwt.py
        password.py
        policy.py
    models/
    net/
    schemas/
frontend/
  login/
  client/
  server/
seed_users.py
README.md
REPOSITORY_CONTEXT.md
CSE461 Project Specification.pdf
```

## Setup

Requires Python 3.11 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
```

Create `backend/.env`:

```dotenv
SERVER_DATABASE_URL=sqlite+aiosqlite:///./backend/server_app.db
CLIENT_DATABASE_URL=sqlite+aiosqlite:///./backend/client_app.db
KEY_STORE_DIR=./backend/keystore
JWT_EXPIRY_MINUTES=60
CLIENT_URL=http://127.0.0.1:8001
SERVER_URL=http://127.0.0.1:8000
SERVER_TCP_HOST=127.0.0.1
SERVER_TCP_PORT=9000
```

`JWT_SECRET` is optional. If omitted, the app generates a random JWT signing key and stores it in `backend/keystore/jwt_signing.key`; the HMAC key is generated automatically. If you provide `JWT_SECRET`, it must be at least 32 bytes and is used only when creating the key file for the first time.

The server generates and persists its RSA-3072 private key in `backend/keystore/server_rsa_private.pem`. The client service obtains the corresponding public key from `GET /api/crypto/public-key`; the private key is never returned.

Seed the local demo users:

```powershell
python seed_users.py
```

The seed script creates:

| Username | Display name |
| --- | --- |
| `ali_hatem05` | Ali Hatem |
| `wael` | Youssef Wael |

The passwords are development credentials defined in `seed_users.py`.

## Run

Start the server first:

```powershell
python -m uvicorn backend.chat.server:app --host 127.0.0.1 --port 8000
```

Start the client in a second terminal:

```powershell
python -m uvicorn backend.chat.client:app --host 127.0.0.1 --port 8001
```

Open:

- Client login: <http://127.0.0.1:8001/>
- Client chat: <http://127.0.0.1:8001/chat>
- Server inbox: <http://127.0.0.1:8000/>

## HTTP and WebSocket endpoints

### Client service

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Login page |
| `POST` | `/api/login` | Authenticate, obtain the server public key, return JWT, and open TCP connection |
| `GET` | `/api/me` | Validate JWT and return current username |
| `POST` | `/api/logout` | Close the user's TCP connection |
| `POST` | `/api/messages` | Send an encrypted, HMAC-protected message |
| `GET` | `/api/info` | Basic client service metadata |

### Server service

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Inbox page |
| `GET` | `/chat` | Inbox page |
| `GET` | `/api/messages` | Read persisted message history |
| `GET` | `/api/crypto/public-key` | Publish the server RSA public key for key wrapping |
| `WebSocket` | `/ws/inbox` | Receive history and live messages |
| `GET` | `/api/info` | Basic server service metadata |

## Message flow

1. The login page submits credentials to the client service.
2. The client verifies the PBKDF2-HMAC-SHA256 password hash in `client_app.db`. Existing bcrypt hashes are upgraded after a successful login.
3. The client returns a signed JWT and opens a TCP connection to the server.
4. The chat page sends message text to `POST /api/messages` with a bearer JWT.
5. The client creates a UUID and UTC timestamp, generates a fresh AES-256 key, and encrypts the message with AES-GCM. The message metadata is authenticated as associated data.
6. The client wraps the AES key with the server's RSA public key using OAEP/SHA-256 and adds an HMAC-SHA-256 digest over the encrypted envelope.
7. The client writes a 4-byte length-prefixed JSON frame containing only the encrypted message to TCP.
8. The server verifies the HMAC, unwraps the AES key with its private key, authenticates/decrypts the message, validates it, and deduplicates by message ID.
9. The server stores the decrypted message in `server_app.db` and broadcasts it to WebSocket inbox clients.
10. The server acknowledges the message using its UUID.

The TCP frame format is a big-endian unsigned 32-bit payload length followed by a UTF-8 JSON document. Maximum payload size is 1 MB.

## Security and operational limits

- The raw TCP listener should remain bound to localhost. The application envelope encrypts message payloads; the TCP connection itself does not use TLS.
- The server decrypts messages before storing and broadcasting them, so database contents and inbox updates are plaintext.
- Browser-to-client API traffic and the public-key endpoint must use authenticated HTTPS outside the local demo; otherwise credentials can be exposed or a network attacker could substitute the RSA public key. Configure trusted TLS and protect the shared HMAC key when deploying services separately.
- The TCP protocol trusts a submitted sender name; it does not perform a separate per-user cryptographic handshake.
- JWTs are stored in browser `sessionStorage`.
- Password hashes and message data are stored locally in SQLite.
- Key files are not encrypted at rest. The key directory must be protected.
- This repository is a local/academic project, not a production hardened communication system.

For a complete implementation-level description, architecture, protocol, cryptographic details, database models, lifecycle behavior, and maintenance guidance, see [REPOSITORY_CONTEXT.md](REPOSITORY_CONTEXT.md).
