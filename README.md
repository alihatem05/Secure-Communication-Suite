# Secure Communication Suite

A two-service chat application. The client owns browser authentication and its user database. The server accepts TCP messages, stores them, and serves the inbox.

## Architecture

```text
Browser A
   | HTTP on localhost
   v
Client FastAPI (:8001)
   | raw TCP :9000, 4-byte length-prefixed JSON
   v
Server TCP listener (inside Server FastAPI :8000)
   | stores message in server_app.db, then broadcasts
   v
Server FastAPI -- WebSocket /ws/inbox --> Browser B
```

The client validates browser logins against users stored in `client_app.db`. After a successful local login, the client app opens a TCP connection to the server. It does not forward passwords or JWTs; the server accepts the sender name in each message, stores it in `server_app.db`, then acknowledges and broadcasts it.

## Features

- Client-owned user authentication using bcrypt password verification.
- Client login returns a local JWT; the client API validates it before forwarding messages.
- One long-lived TCP connection per logged-in username, with one reconnect attempt if the connection fails.
- Length-prefixed UTF-8 JSON frames over raw TCP.
- HMAC-SHA-256 message integrity validation using a persistent shared key.
- Persistent key management for the HMAC and JWT signing keys.
- Persistent server message history plus live WebSocket inbox updates.
- Client-side user storage, with a seed script for local `alice` and `bob` accounts.

## Technology

- Python 3.11+, FastAPI, and Uvicorn.
- SQLAlchemy async and `aiosqlite`.
- Passlib/bcrypt, `python-jose` JWT authentication, and HMAC-SHA-256 integrity.
- Standard-library `asyncio`, `struct`, `json`, and `uuid` for TCP transport and message IDs.
- Static HTML, CSS, and JavaScript frontend; this repository does not currently contain a React app or frontend build system.

## Project structure

```text
backend/
  config.py                    Database, URL, and TCP settings
  database.py                  Per-service database engine/session creation
  requirements.txt             Python dependencies
  chat/
    client.py                  Client FastAPI app and client DB/TCP/key lifespan
    server.py                  Server FastAPI app and TCP/key listener lifespan
    client_tcp.py              Per-user TCP connection manager
    server_tcp.py              HMAC-verified TCP message handler
    crypto/
      hashing.py               Canonical message HMAC generation and verification
      key_manager.py           Persistent JWT and HMAC key storage
    net/
      framing.py               Length-prefixed JSON frame helpers
    api/
      controllers/
        client_controller.py   Local login, JWT validation, and TCP forwarding
        chat_controller.py     Server persistence and inbox broadcasting
    models/
      base.py                  Separate server and client metadata
      user.py                  Client-side user model
      message.py               Server-side message model
    schemas/
      auth.py                  Login and JWT response schemas
      chat.py                  Client and server message schemas
    services/auth/
      auth_service.py          Client-side credential lookup
      jwt.py                   JWT creation and validation with a managed key
      password.py              Existing bcrypt verification and hashing
seed_users.py                  Add demo users to the client database
frontend/
  login/                       Login HTML, JavaScript, and CSS
  client/                      Message composer HTML, JavaScript, and CSS
  server/                      Inbox HTML, JavaScript, and CSS
tests/
  test_key_manager.py          Persistent key storage tests
.gitignore
README.md
```

The key manager stores the JWT signing key and message HMAC key under `backend/keystore/` by default. Both local services use this same directory. Set `KEY_STORE_DIR` when the services need a different shared location, and restrict access to that directory. The key files are generated on first startup and stored as raw key material, not encrypted at rest; do not delete or replace them while tokens or messages are in use. Existing `JWT_SECRET` values are used only to seed the managed JWT key when no key file exists.

## Configuration

The app loads `backend/.env`. Create that file with the settings below if it does not exist. A persistent JWT signing key is generated automatically; optionally set `JWT_SECRET` once to bootstrap the key from an existing deployment.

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

The client database contains `users`; the server database contains `chat_messages`. Each service opens and creates tables in its own database. The client never connects to the server database. An older server database may retain an unused `users` table from a previous version.

## Run locally

From the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
```

Create the accounts configured in the seed script:

```powershell
python seed_users.py
```

Use the usernames and passwords configured in `seed_users.py` to log in. These accounts are for local development only.

Start the server first so its TCP listener is ready:

```powershell
python -m uvicorn backend.chat.server:app --host 127.0.0.1 --port 8000
```

Start the client in another terminal:

```powershell
python -m uvicorn backend.chat.client:app --host 127.0.0.1 --port 8001
```

Open <http://127.0.0.1:8001/> to log in and send a message. The server inbox is at <http://127.0.0.1:8000/>.

## Message protocol

The client checks the username and password against its own database, then opens a TCP connection without an authentication handshake. It sends messages in this format:

```json
{"type":"message","id":"<uuid>","sender":"alice","text":"Hello","timestamp":"<ISO timestamp>","digest":"<HMAC-SHA-256 hex>"}
```

The digest covers the canonical JSON representation of `type`, `id`, `sender`, `text`, and `timestamp`; the `digest` field itself is not included. The server verifies the HMAC before validating and storing the message, then broadcasts it to connected `/ws/inbox` clients and replies with `{"type":"ack","id":"<uuid>"}`. The server also exposes `GET /api/messages` for persisted history.

## HTTP routes

| App | Route | Purpose |
| --- | --- | --- |
| Client | `POST /api/login` | Validate local credentials, connect to the TCP server, and return a local JWT |
| Client | `GET /api/me` | Validate the local JWT and return the username |
| Client | `POST /api/logout` | Close that username's TCP connection |
| Client | `POST /api/messages` | Validate the JWT and forward a message over TCP |
| Server | `GET /api/messages` | Read persisted messages |
| Server | `WS /ws/inbox` | Send stored history and live message updates |

## Security scope

Passwords are checked locally against bcrypt hashes in the client database. The TCP protocol uses a shared HMAC key to protect message integrity and verify that the sender possesses the key, but it does not encrypt message contents or provide per-user identity at the TCP layer. Protect the key-store directory and ensure both services use the same key files; anyone who obtains the HMAC key can forge messages. The TCP connection is raw and unencrypted; keep it bound to localhost as configured and do not expose these development services to an untrusted network.
