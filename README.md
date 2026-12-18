# Secure Communication Suite

A local two-service message system built with FastAPI, SQLite, raw TCP, browser WebSockets, PBKDF2-HMAC-SHA256 password hashes, JWTs, RSA-OAEP/AES-GCM client-to-server transport encryption, and encrypted message storage.

## Overview

The suite separates identity from message delivery:

- The **client service** owns browser login and user credentials.
- The **server service** receives messages from the client service, verifies and decrypts the transport envelope, encrypts message text at rest, and displays its message history.
- The client service authenticates users and encrypts each message for transport to the server.

```text
Login browser -> Client HTTP API (:8001)
                       |
                       | JWT for HTTP authorization
                       v
Client chat page -> Client HTTP API -> TCP socket (:9000) -> Server service (:8000)
                                                                   |
                                                                   v
                                                     SQLite history + shared WebSocket
```

## Features

- Local username/password login with PBKDF2-HMAC-SHA256 password hashes and strength checks for new seed credentials
- Automatic migration of existing bcrypt password hashes after a successful login
- JWT-based authorization for client HTTP endpoints
- Persistent JWT signing and HMAC keys
- RSA-3072 OAEP/SHA-256 and AES-GCM client-service-to-server message encryption
- AES-256-GCM encryption of stored message text using a separately provisioned storage key
- Per-user, reconnectable TCP connections
- HTTPS for both FastAPI services and WSS for the inbox
- TLS 1.2+ with certificate and hostname validation for the internal TCP connection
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
    index.html
    styles.css
  server/
seed_users.py
tests/
README.md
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
CLIENT_URL=https://localhost:8001
SERVER_URL=https://localhost:8000
SERVER_TCP_HOST=127.0.0.1
SERVER_TCP_PORT=9000
TLS_CERT_FILE=backend/tls-cert.pem
TLS_KEY_FILE=backend/tls-key.pem
TLS_CA_FILE=backend/tls-ca-cert.pem
TLS_SERVER_NAME=localhost
MESSAGE_STORAGE_KEY=<base64-encoded 32-byte key>
```

Use a server certificate with `localhost` and `127.0.0.1` in its Subject Alternative Names. For local development, add the local CA certificate (`backend/tls-ca-cert.pem`) to the operating system/browser trust store and point `TLS_CA_FILE` to it. For deployment, use a certificate issued by a trusted certificate authority and keep the private key outside source control. The same server certificate and key protect the HTTPS services and internal TCP listener; `TLS_CA_FILE` is the trust bundle used by the client service for HTTPS and TCP verification. `TLS_SERVER_NAME` must match a DNS name or IP address in the server certificate.

TLS certificates, private keys, `.env`, databases, and runtime key stores are local-only and excluded from Git. Provision valid certificate, key, and CA files before starting the services; never commit private keys.

`JWT_SECRET` is optional. If omitted, the app generates a random JWT signing key and stores it in `backend/keystore/jwt_signing.key`; the HMAC key is generated automatically. If you provide `JWT_SECRET`, it must be at least 32 bytes and is used only when creating the key file for the first time.

Generate `MESSAGE_STORAGE_KEY` once with `python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"`. Store it in the server's protected environment or a secret manager, not in source control or the database. The server refuses to start if the key is absent or invalid; losing it makes stored message text unrecoverable.

The server generates and persists an RSA-3072 transport key in `backend/keystore/server_rsa_private.pem`. The client service obtains its public key from `GET /api/crypto/public-key` and uses it to protect messages sent to the server.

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
python -m uvicorn backend.chat.server:app --host 127.0.0.1 --port 8000 --ssl-certfile backend/tls-cert.pem --ssl-keyfile backend/tls-key.pem
```

Start the client in a second terminal:

```powershell
python -m uvicorn backend.chat.client:app --host 127.0.0.1 --port 8001 --ssl-certfile backend/tls-cert.pem --ssl-keyfile backend/tls-key.pem
```

Open:

- Client login: <https://localhost:8001/>
- Client chat: <https://localhost:8001/chat>
- Server inbox: <https://localhost:8000/>

## HTTP and WebSocket endpoints

### Client service

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Login page |
| `POST` | `/api/login` | Authenticate, obtain the server transport public key, return JWT, and open TCP connection |
| `GET` | `/api/me` | Validate JWT and return current username |
| `POST` | `/api/logout` | Close the user's TCP connection |
| `POST` | `/api/messages` | Send a message to the server |
| `GET` | `/api/info` | Basic client service metadata |

### Server service

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Inbox page |
| `GET` | `/chat` | Inbox page |
| `GET` | `/api/crypto/public-key` | Publish the server RSA public key for transport encryption |
| `WebSocket` | `/ws/inbox` | Display server message history and live messages |
| `GET` | `/api/info` | Basic server service metadata |

## Message flow

1. The login page submits credentials to the client service.
2. The client verifies the PBKDF2-HMAC-SHA256 password hash in `client_app.db`. Existing bcrypt hashes are upgraded after a successful login.
3. The client returns a signed JWT and opens a TCP connection to the server.
4. The authenticated browser submits its message, sender, ID, and timestamp to the client API.
5. The client service encrypts the message with a fresh AES-GCM key, wraps that key with the server RSA public key, and authenticates the transport envelope with HMAC-SHA-256.
6. The server verifies and decrypts the transport envelope, then validates the message and sender metadata.
7. The server encrypts message text with AES-GCM using `MESSAGE_STORAGE_KEY`, writes it to `server_app.db`, and broadcasts it to the shared inbox.

The TCP frame format is a big-endian unsigned 32-bit payload length followed by a UTF-8 JSON document. Maximum payload size is 1 MB.

## Tests

Run the Python tests with `python -m pytest`.

The test cases cover:

- Authenticated message submission and sender binding
- RSA transport-envelope encryption and HMAC tampering
- TCP pipeline storage and rejection of an invalid HMAC
- At-rest key validation, AES-GCM storage integrity, and encrypted message persistence
- TLS encryption, trusted certificate validation, and hostname mismatch rejection

Last verified: **9 Python tests passed**.

## Security and operational limits

- The server decrypts transport messages and can read message text before storing it encrypted at rest. The shared inbox WebSocket is publicly readable.
- Existing messages encrypted for browser recipients are not readable by the server. Legacy server database schemas are not migrated automatically and may need to be recreated or migrated separately.
- Database message text is AES-GCM encrypted at rest with a key separate from the database. Key loss prevents recovery; rotating the key requires re-encrypting stored rows.
- Both FastAPI services must be launched with Uvicorn's TLS certificate and key options; the internal TCP listener requires TLS and the client verifies its certificate and hostname. The browser uses WSS when served over HTTPS. Do not launch the HTTP services without TLS options.
- The raw TCP listener should remain bound to localhost unless network access is required. TLS protects the connection, while the transport envelope also uses HMAC integrity.
- The server's public WebSocket exposes message text and metadata; it is intended only for the local demo.
- The TCP protocol trusts the authenticated client service to provide the sender identity; it does not independently authenticate each user at the TCP layer.
- JWTs are stored in browser `sessionStorage`.
- Password hashes and message metadata are stored locally in SQLite.
- Key files are not encrypted at rest. The key directory must be protected.
- This repository is a local/academic project, not a production hardened communication system.
