# Secure Communication Suite

A local two-service chat system built with FastAPI, SQLite, raw TCP, browser WebSockets, PBKDF2-HMAC-SHA256 password hashes, JWTs, browser-to-browser AES-GCM/RSA-OAEP encryption, and encrypted message storage.

## Overview

The suite separates identity from message delivery:

- The **client service** owns browser login and user credentials.
- The **server service** receives user-encrypted messages, encrypts them again for storage, and relays ciphertext without seeing message plaintext.
- Browsers generate and retain non-exportable RSA private keys locally; the client API publishes public keys and routes direct messages.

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
- Browser-held RSA-3072 identity keys stored as non-extractable CryptoKeys in IndexedDB
- One-to-one end-to-end message encryption with AES-256-GCM and RSA-OAEP/SHA-256 key wrapping for sender and recipient
- AES-256-GCM encryption of stored message envelopes using a separately provisioned storage key
- Per-user, reconnectable TCP connections
- Length-prefixed UTF-8 JSON transport
- RSA-3072 OAEP/SHA-256 transport-envelope key wrapping and HMAC-SHA-256 integrity verification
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
      storage.py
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
    app.js
    crypto.mjs
    index.html
    styles.css
  server/
seed_users.py
tests/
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
MESSAGE_STORAGE_KEY=<base64-encoded 32-byte key>
```

`JWT_SECRET` is optional. If omitted, the app generates a random JWT signing key and stores it in `backend/keystore/jwt_signing.key`; the HMAC key is generated automatically. If you provide `JWT_SECRET`, it must be at least 32 bytes and is used only when creating the key file for the first time.

Generate `MESSAGE_STORAGE_KEY` once with `python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"`. Store it in the server's protected environment or a secret manager, not in source control or the database. The server refuses to start if the key is absent or invalid; losing it makes stored message envelopes unrecoverable.

The server generates and persists an RSA-3072 transport key in `backend/keystore/server_rsa_private.pem`. The client service obtains its public key from `GET /api/crypto/public-key`; this key protects the client-service-to-server transport envelope, not user-to-user messages.

Each browser generates a separate RSA-3072 user keypair. Its private key is non-extractable and remains in that browser's IndexedDB; only the public key is registered with the client service. Clearing browser data or replacing that public key can make prior messages unreadable. There is no multi-device key synchronization or key recovery.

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
| `PUT` | `/api/keys/me` | Register the browser's RSA public key |
| `GET` | `/api/keys` | List registered public keys for direct messaging |
| `POST` | `/api/logout` | Close the user's TCP connection |
| `POST` | `/api/messages` | Relay an end-to-end encrypted direct message |
| `GET` | `/api/messages` | Read messages sent or received by the authenticated user |
| `GET` | `/api/info` | Basic client service metadata |

### Server service

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Inbox page |
| `GET` | `/chat` | Inbox page |
| `GET` | `/api/messages` | Return per-user encrypted message history to an HMAC-authenticated client service |
| `GET` | `/api/crypto/public-key` | Publish the server RSA public key for key wrapping |
| `WebSocket` | `/ws/inbox` | Receive history and live messages |
| `GET` | `/api/info` | Basic server service metadata |

## Message flow

1. The login page submits credentials to the client service.
2. The client verifies the PBKDF2-HMAC-SHA256 password hash in `client_app.db`. Existing bcrypt hashes are upgraded after a successful login.
3. The client returns a signed JWT and opens a TCP connection to the server.
4. The browser encrypts the message for its sender and recipient, then sends the ciphertext to `POST /api/messages` with a bearer JWT.
5. The browser obtains the recipient's registered public key and creates a UUID, timestamp, fresh AES-256 key, and nonce.
6. The browser encrypts message text with AES-GCM, authenticating the sender, recipient, ID, and timestamp as associated data. It wraps the AES key independently to the sender's and recipient's RSA public keys.
7. The browser sends only this end-to-end encrypted envelope to the authenticated client API. The client service wraps the envelope for server transport and authenticates it with HMAC-SHA-256.
8. The server verifies and decrypts only the client/server transport envelope. It cannot decrypt the user-to-user message.
9. The server encrypts the stored envelope with AES-GCM using `MESSAGE_STORAGE_KEY`, writes it to `server_app.db`, and broadcasts only the end-to-end ciphertext and metadata.
10. The recipient's authenticated client API returns messages addressed to that user. The browser unwraps the AES key using its local private key and decrypts the message; the sender can decrypt their copy as well.

The TCP frame format is a big-endian unsigned 32-bit payload length followed by a UTF-8 JSON document. Maximum payload size is 1 MB.

## Tests

Run the Python tests with `python -m pytest` and the browser Web Crypto tests with Node.js 20 or newer using `node --test tests\crypto.test.mjs`.

The test cases cover:

- Client public-key registration, key listing, and key replacement detection
- Authenticated direct-message submission, sender binding, and service-authenticated recipient inbox filtering
- Browser sender/recipient decryption, third-party rejection, and ciphertext/metadata tampering
- RSA transport-envelope encryption and HMAC tampering
- TCP pipeline storage and rejection of an invalid HMAC
- At-rest key validation, AES-GCM storage integrity, and legacy plaintext-column migration

Last verified: **10 Python tests passed** and **2 Node.js tests passed**.

## Security and operational limits

- The server cannot decrypt user-to-user messages, but sender/recipient names, IDs, and timestamps remain visible to the server and public inbox WebSocket.
- Database message envelopes are AES-GCM encrypted at rest with a key separate from the database. Key loss prevents recovery; rotating the key requires re-encrypting stored rows.
- Browser-to-client HTTP traffic and public-key distribution must use authenticated HTTPS outside the local demo. Without HTTPS, credentials and key authenticity are exposed to active network attackers.
- The raw TCP listener should remain bound to localhost. The transport envelope has HMAC integrity; the TCP connection itself does not use TLS.
- The server's public WebSocket exposes encrypted envelopes and message metadata. The client message API requires JWT authentication and filters messages to the logged-in sender/recipient.
- A browser private key is local to one browser profile. Clearing IndexedDB or replacing a key prevents reading older messages encrypted to the previous key.
- The TCP protocol trusts the authenticated client service to provide the sender identity; it does not independently authenticate each user at the TCP layer.
- JWTs are stored in browser `sessionStorage`.
- Password hashes and message metadata are stored locally in SQLite. Public keys are stored in the client database.
- Key files are not encrypted at rest. The key directory must be protected.
- This repository is a local/academic project, not a production hardened communication system.

For a complete implementation-level description, architecture, protocol, cryptographic details, database models, lifecycle behavior, and maintenance guidance, see [REPOSITORY_CONTEXT.md](REPOSITORY_CONTEXT.md).
