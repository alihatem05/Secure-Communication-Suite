# Secure Communication Suite - Repository Context

This document is an implementation-level reference for LLMs, maintainers, and developers modifying the repository. It describes the code as it exists in the workspace.

## 1. Purpose and scope

Secure Communication Suite is a local, two-process chat application created around a FastAPI client/server architecture. It demonstrates:

- Separated client authentication and server message storage
- PBKDF2-HMAC-SHA256 password hashing and legacy bcrypt migration
- JWT authorization
- Persistent JWT, HMAC, and RSA keys
- RSA-3072 OAEP/SHA-256 and AES-256-GCM encryption for client-service-to-server message transport
- AES-256-GCM encryption of message text at rest in SQLite
- HMAC-SHA-256 integrity verification of the client-to-server transport envelope
- HTTPS for both FastAPI services and TLS 1.2+ for the internal TCP stream
- Length-framed TCP messaging
- SQLite persistence
- Live WSS updates to the server inbox
- Static browser frontends

The authenticated browser submits a message to the client service. The client service encrypts it in an RSA-OAEP/AES-GCM transport envelope and forwards it over TCP. The server verifies and decrypts that envelope, stores the message text encrypted with a separately provisioned AES-GCM storage key, and displays it in its inbox. The server can read submitted message text; this is not end-to-end encryption and there is no recipient-routing feature. RSA key wrapping is implemented for client-service-to-server transport, not for sharing keys between communication partners. The repository does not implement mutual TLS, passwordless authentication, recipient-specific messaging, replay protection, or production secrets management.

Implemented security modules:

- Block cipher: AES-256-GCM encrypts client-to-server transport payloads and server-side database payloads.
- Public-key cryptosystem: the server's RSA-3072 OAEP/SHA-256 public key wraps transport AES keys.
- Hashing and integrity: AES-GCM authenticates message content/metadata; HMAC-SHA-256 authenticates client-to-server transport envelopes; PBKDF2-HMAC-SHA-256 derives password hashes.
- Key management: JWT/HMAC and server transport keys are persisted in the configured key store; `MESSAGE_STORAGE_KEY` is injected separately from the database.
- Authentication: username/password login and JWT-protected client HTTP routes.
- Internet services security: authenticated client APIs run over HTTPS, the inbox uses WSS, and the client-service/server TCP transport uses TLS plus the encrypted, HMAC-protected message envelope.

The included `CSE461 Project Specification.pdf` is the project specification document. Source code, configuration, and behavior in this repository should take precedence if the specification and implementation differ.

## 2. Runtime architecture

```text
+------------------+      HTTPS / JSON       +--------------------+
| Login browser    | ----------------------> | Client FastAPI     |
| or chat browser  |                         | 127.0.0.1:8001     |
+------------------+                         +---------+----------+
                                                       |
                                                       | bearer JWT
                                                       | for protected calls
                                                       v
                                              +----------------+
                                              | Client browser |
                                              | chat state     |
                                              +-------+--------+
                                                      |
                                                      | POST /api/messages
                                                      v
+------------------+     TLS TCP / JSON     +--------------------+
| Server inbox     | <---------------------- | Client FastAPI     |
| browser          |          WSS            | client_tcp.py      |
+--------+---------+                         +---------+----------+
         |                                             |
         | live history and updates                    | length-framed encrypted
         |                                             | AES-GCM/RSA JSON envelope
         v                                             v
+--------------------+                         +--------------------+
| Server FastAPI     | <---------------------- | TLS TCP listener  |
| 127.0.0.1:8000     |                         | 127.0.0.1:9000     |
+---------+----------+                         +---------+----------+
          |                                            |
          v                                            v
+--------------------+                         +--------------------+
| server_app.db      |                         | Shared HMAC key    |
| chat_messages      |                         | HMAC integrity     |
+--------------------+                         +--------------------+
```

At login, the client service fetches the server transport RSA public key from `GET /api/crypto/public-key` and retains it on the user's `ServerConnection`. When the authenticated browser submits a message, the client service encrypts it for the server and authenticates the transport envelope with HMAC. The server decrypts the message, encrypts its text under `MESSAGE_STORAGE_KEY`, and sends history/live updates to its inbox WebSocket. The client and server are separate FastAPI applications and normally run in separate Uvicorn processes. They must share the key-store directory for JWT/HMAC key material. The server storage key is separately provisioned.

## 3. Repository structure

```text
.
|-- CSE461 Project Specification.pdf
|-- README.md
|-- REPOSITORY_CONTEXT.md
|-- seed_users.py
|-- backend/
|   |-- .env                     Ignored; runtime environment values
|   |-- app.db                   Older/unspecified local database artifact
|   |-- client_app.db            Local client SQLite database
|   |-- server_app.db            Local server SQLite database
|   |-- tls-ca-cert.pem          Ignored local CA certificate
|   |-- tls-cert.pem             Ignored local server certificate
|   |-- tls-key.pem              Ignored local TLS private key
|   |-- config.py                Environment and path configuration
|   |-- database.py              Async SQLAlchemy engine/session helpers
|   |-- requirements.txt         Python dependencies
|   |-- keystore/
|   |   |-- jwt_signing.key      Persistent JWT signing key
|   |   |-- message_hmac.key     Persistent shared HMAC key
|   |   `-- server_rsa_private.pem Persistent server RSA private key
|   |-- venv/                    Optional local virtual environment; not source
|   `-- chat/
|       |-- client.py            Client FastAPI app and lifespan
|       |-- server.py            Server FastAPI app and lifespan
|       |-- client_tcp.py        User TCP connection pool and reconnection
|       |-- server_tcp.py        TCP listener and message handling
|       |-- api/controllers/
|       |   |-- client_controller.py
|       |   `-- chat_controller.py
|       |-- crypto/
|       |   |-- key_manager.py
|       |   |-- hashing.py
|       |   |-- aes.py           AES-256-GCM primitives
|       |   |-- rsa.py           RSA key serialization and OAEP
|       |   |-- envelope.py      Client/server transport envelope
|       |   |-- storage.py       Encrypted database payloads
|       |   `-- auth/
|       |       |-- auth_service.py
|       |       |-- jwt.py
|       |       |-- password.py
|       |       `-- policy.py
|       |-- models/
|       |   |-- base.py
|       |   |-- user.py
|       |   `-- message.py
|       |-- net/
|       |   |-- framing.py
|       |   `-- tls.py
|       |-- schemas/
|       |   |-- auth.py
|       |   `-- chat.py
|-- frontend/
    |-- login/
    |   |-- index.html
    |   |-- login.js
    |   `-- styles.css
    |-- client/
    |   |-- index.html
    |   |-- app.js
    |   `-- styles.css
    `-- server/
        |-- index.html
        |-- app.js
        `-- styles.css
`-- tests/
|   |-- test_client_send.py
|   |-- test_crypto_envelope.py
|   |-- test_server_pipeline.py
|   |-- test_storage.py
|   `-- test_tls.py
```

Directories and files matching the Python virtual environment, SQLite databases, key stores, TLS certificates and private keys, and `backend/certs/` are ignored by Git. The RSA private key is runtime-generated within the ignored key-store directory. TLS certificates and keys are provisioned locally and must not be committed. `backend/app.db` is not selected by the current database configuration.

The current local `backend/.env` uses HTTPS URLs on `localhost`, `backend/tls-cert.pem`, `backend/tls-key.pem`, and `backend/tls-ca-cert.pem`. The local CA certificate is trusted in the Windows current-user root store. These files and the environment file are ignored by Git; each checkout must provision its own TLS material and trust.

## 4. Configuration

`backend/config.py` loads `backend/.env` and exposes module constants.

| Variable | Default | Use |
| --- | --- | --- |
| `SERVER_DATABASE_URL` | `sqlite+aiosqlite:///./backend/server_app.db` | Server SQLAlchemy async URL |
| `CLIENT_DATABASE_URL` | `sqlite+aiosqlite:///./backend/client_app.db` | Client SQLAlchemy async URL |
| `KEY_STORE_DIR` | `backend/keystore` resolved to an absolute path | JWT, HMAC, and server RSA key storage |
| `JWT_SECRET` | none | Bootstrap value for a new JWT key |
| `JWT_EXPIRY_MINUTES` | no code default | JWT expiration duration |
| `CLIENT_URL` | no code default | Allowed CORS origin |
| `SERVER_URL` | no code default | Client metadata and server public-key retrieval |
| `SERVER_TCP_HOST` | `127.0.0.1` | TCP listener and client destination |
| `SERVER_TCP_PORT` | `9000` | TLS TCP listener and client destination |
| `TLS_CERT_FILE` | no default | PEM server certificate used by Uvicorn and the TLS TCP listener |
| `TLS_KEY_FILE` | no default | PEM private key for `TLS_CERT_FILE`; required to start the server TCP listener |
| `TLS_CA_FILE` | system trust store | Optional PEM trust bundle used by the client service for HTTPS and TCP verification |
| `TLS_SERVER_NAME` | `SERVER_TCP_HOST` | Expected certificate hostname for the internal TCP TLS connection |
| `MESSAGE_STORAGE_KEY` | required; no default | Base64-encoded 32-byte AES-GCM key for server-side message-text encryption at rest |
| `ALGORITHM` | `HS256` | JWT signing algorithm |

`JWT_EXPIRY_MINUTES`, `CLIENT_URL`, and `SERVER_URL` are read without defaults. A complete `backend/.env` must define them or startup/URL generation can fail. The server also requires `MESSAGE_STORAGE_KEY`; it fails closed if this key is missing or invalid. `TLS_CERT_FILE` and `TLS_KEY_FILE` must point to a matching server certificate and private key. `TLS_CA_FILE` may point to a PEM CA bundle; if absent, the client uses the system trust store. The client shares this trust context for its HTTPS public-key request and TCP TLS connection.

Relative SQLite URLs are resolved relative to the process working directory. Run commands from the repository root.

## 5. Dependencies

`backend/requirements.txt` defines:

- `fastapi>=0.115`
- `uvicorn[standard]>=0.30`
- `sqlalchemy[asyncio]>=2.0`
- `aiosqlite>=0.20`
- `python-jose[cryptography]>=3.3`
- `cryptography>=42.0`
- `bcrypt>=4.0`
- `python-dotenv>=1.0`
- `httpx>=0.27`
- `pytest>=8.0`

TLS uses Python's standard-library `ssl`; there is no package lock file or frontend package/build system.

## 6. Database architecture

`backend/database.py` creates one async SQLAlchemy engine and async session factory per application.

### Client database

Default: `backend/client_app.db`.

The client app metadata is `ClientBase` and creates the `users` table.

`User` fields:

| Column | Type | Constraints |
| --- | --- | --- |
| `id` | UUID | Primary key |
| `created_at` | datetime | Not null |
| `username` | string(50) | Unique, indexed |
| `display_name` | string(100) | Required |
| `password_hash` | string(255) | Required |

The current model does not use a browser `public_key` column or user-key registration. Older client databases may retain an unused nullable `public_key` column; startup does not remove it. The client app never writes to or queries the server database directly.

### Server database

Default: `backend/server_app.db`.

The server app metadata is `Base` and creates the `chat_messages` table.

`ChatMessageRecord` fields:

| Column | Type | Constraints |
| --- | --- | --- |
| `id` | string(100) | Primary key |
| `sender` | string(40) | Not null |
| `encrypted_payload` | text | Not null; versioned AES-GCM ciphertext including nonce |
| `timestamp` | datetime with timezone | Indexed, not null |

`encrypted_payload` contains the message text serialized as compact JSON and encrypted with AES-GCM under `MESSAGE_STORAGE_KEY`. The record ID, sender, and timestamp remain visible metadata. Timestamp storage converts aware timestamps to UTC and removes timezone metadata before SQLite inserts. Reads normalize naive timestamps to UTC.

There is no server-message migration. `create_all` creates missing tables but does not alter existing `chat_messages` schemas. Existing server databases that still have a required `recipient` column or plaintext `text` instead of `encrypted_payload` are incompatible with current inserts; they must be recreated when data can be discarded or migrated separately. Old browser-encrypted payloads cannot be decrypted by the server. Older client databases may retain an unused nullable user `public_key` column.

## 7. Seed data

`seed_users.py` initializes `ClientBase.metadata` and inserts missing demo users:

| Username | Display name | Seed password |
| --- | --- | --- |
| `ali_hatem05` | Ali Hatem | `13030555a` |
| `wael` | Youssef Wael | `12345` |

The script does not update existing password hashes or display names. It only adds a username if that username is absent. New seed passwords are checked against the policy in `backend/chat/crypto/auth/policy.py`.

New password hashes use PBKDF2-HMAC-SHA256:

```python
hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
```

Seed credentials are development data and should not be deployed as-is.

## 8. Key management

`backend/chat/crypto/key_manager.py` defines `KeyManager`.

Supported key names:

| Name | File | Size rule |
| --- | --- | --- |
| `jwt_signing` | `jwt_signing.key` | at least 32 bytes |
| `message_hmac` | `message_hmac.key` | exactly 32 bytes |

The key manager also stores the server RSA private key in `server_rsa_private.pem`. It is an RSA-3072 key serialized as an unencrypted PKCS#8 PEM file. The public half is serialized as SubjectPublicKeyInfo PEM for publication; the private half is never returned by the API.

`MESSAGE_STORAGE_KEY` is a separate base64-encoded, exactly 32-byte AES key loaded by `storage.load_storage_key`. The server requires it at startup and does not create a replacement automatically. Provision it through a protected environment or secret manager, separate from the database. It is not a `KeyManager`-managed key and must not be stored in source control.

Behavior:

1. Create the storage directory if missing.
2. Check an in-memory cache for the key.
3. Read `<name>.key` if it exists.
4. Otherwise create a temporary file containing random bytes or the JWT bootstrap key.
5. Atomically link the temporary file into the final key path.
6. Read and validate the final file.
7. Cache the key in the application's `KeyManager`.

JWT bootstrap behavior:

- If `JWT_SECRET` is set and no JWT key file exists, the UTF-8 bytes are used as initial key material.
- It must be at least 32 bytes.
- If `JWT_SECRET` changes after the file exists, it does not replace the stored key.
- If no bootstrap secret exists, JWT key material is generated randomly.

HMAC behavior always generates random key material with `os.urandom(32)` if no HMAC file exists.

Both client and server call `create_application_key_manager()` during lifespan startup and use the same configured directory. The server lifespan additionally calls `get_or_create_rsa_private_key()` and loads `MESSAGE_STORAGE_KEY` before starting the TCP listener. At login, the client fetches and parses the server's published public key; for each message it uses that key to wrap the fresh transport AES key. The server uses its private key to unwrap it. This is server-client transport key wrapping, not user-to-user key sharing.

The JWT and HMAC files contain raw binary material; the RSA private key is PEM. None is encrypted at rest. `KEY_STORE_DIR` should not be committed or exposed. The key-store directory should be backed up consistently with issued JWTs and HMAC deployment assumptions. The server RSA key must remain stable while clients hold connections initialized with its public key. Loss of `MESSAGE_STORAGE_KEY` makes stored message text unrecoverable; rotation requires decrypting and re-encrypting all stored records.

## 9. Password authentication

`backend/chat/crypto/auth/password.py` provides PBKDF2-HMAC-SHA256 hashing and verification. `policy.py` checks length, common-password, character-diversity, and username rules for newly seeded passwords. Existing bcrypt hashes are checked during login and replaced with PBKDF2 hashes after successful verification.

`auth_service.authenticate_user`:

1. Runs `SELECT` for the exact username.
2. Returns `None` for no matching user.
3. Verifies the PBKDF2-HMAC-SHA256 hash, or upgrades a valid legacy bcrypt hash.
4. Returns the `User` ORM object for success.

The login request strips surrounding whitespace from the submitted username. Password whitespace is preserved.

Pydantic constraints:

- Username maximum length: 64 characters in the HTTP request
- Password maximum length: 256 characters
- Stored username maximum: 50 characters

## 10. JWT authorization

`backend/chat/crypto/auth/jwt.py` creates HS256 JWTs with:

- `sub`: username
- `exp`: current UTC time plus `JWT_EXPIRY_MINUTES`

Decoding verifies the signature and expiration and requires `sub` to be a non-empty string.

Login returns:

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "username": "alice",
  "display_name": "Alice"
}
```

Protected client routes use FastAPI's HTTP bearer scheme.

The browser stores the token in `sessionStorage` under `chat-access-token`. It is lost when the browser tab session is closed and is sent on each protected client API request as `Authorization: Bearer <token>`.

The JWT is local to the client HTTP service; it is not sent to the TCP server. `/api/me` also requires the browser username to exist in the in-memory `server_connections` map.

## 11. Client FastAPI application

`backend/chat/client.py` creates the client app.

Startup lifespan:

1. Create the client SQLAlchemy engine/session factory.
2. Create/load the JWT and HMAC keys.
3. Create missing client database tables.
4. Leave any unused legacy `users.public_key` column in an existing client database untouched.
5. Yield application availability.
6. Close all active TCP connections.
7. Dispose the SQLAlchemy engine.

Mounted static directories:

- `/static/login`
- `/static/client`

Pages:

- `/` serves the login page.
- `/chat` serves the client chat page.

The app configures CORS with `CLIENT_URL` as the allowed origin, but both frontends are also served from the client app on localhost.

## 12. Client TCP connection manager

`backend/chat/client_tcp.py` maintains:

```python
server_connections: dict[str, ServerConnection]
connections_lock: asyncio.Lock
```

Each login username maps to one `ServerConnection`. The TCP timeout is 10 seconds.

At login, `client_controller.login` fetches `SERVER_URL/api/crypto/public-key` with a 5-second HTTP timeout, parses the returned public-key PEM as RSA, then creates the connection with that public key. An unavailable or malformed key returns HTTP 503. The public key is held by the connection and used for every message sent through it, including after a TCP reconnect.

The browser sends a plaintext message, sender, ID, and timestamp to the JWT-protected `POST /api/messages` route. The client service verifies the sender against the JWT, encrypts the message for the server transport key, authenticates the envelope with HMAC, and submits it over TCP. Clients do not retrieve history or route messages to other users; message history is displayed by the server inbox.

`ServerConnection.connect(username)`:

1. Locks the connection.
2. Stores the username in the object.
3. Opens `asyncio.open_connection`.
4. Raises `ConnectionError` on OS, timeout, or connection failure.

`ServerConnection.request(payload)`:

1. Requires an associated username.
2. Opens the socket if absent or closed.
3. Sends the payload frame.
4. Waits up to 10 seconds for a JSON response.
5. Accepts only `ack` or `error` response types.
6. Attempts at most two sends, including one reconnect attempt.
7. Discards/reopens the socket after a failed attempt.

`close()` optionally sends `{"type":"logout"}` to the server and closes the stream.

When a second login succeeds for the same username, the previous connection is closed and replaced.

## 13. TCP framing protocol

`backend/chat/net/framing.py` implements:

```text
4-byte unsigned big-endian length
N bytes of UTF-8 JSON
```

`send_frame` calls `struct.pack(">I", len(data))`, writes the header and body, then drains.

`recv_frame`:

- Reads exactly 4 header bytes.
- Decodes the size as `>I`.
- Rejects payloads above 1,000,000 bytes.
- Reads exactly the declared payload length.
- Raises `ConnectionError` for incomplete frames.

`recv_json` parses UTF-8 JSON with `json.loads`. JSON decoding exceptions and invalid types may propagate to the TCP handler.

There is no stream session nonce, sequence number, or timestamp authorization. The TCP stream, including connection setup and frame headers, uses TLS 1.2 or newer and the client verifies the server certificate and hostname.

## 14. TCP message payload

The client service sends this encrypted envelope over TCP. Its decrypted `text` is compact JSON containing the submitted message fields:

```json
{
  "type": "message",
  "id": "<uuid4>",
  "sender": "<authenticated HTTP username>",
  "timestamp": "<UTC ISO 8601>",
  "encrypted_key": "<base64 RSA-OAEP wrapped AES key>",
  "nonce": "<base64 12-byte AES-GCM nonce>",
  "ciphertext": "<base64 client/server AES-GCM ciphertext and tag>",
  "digest": "<64 hex characters>"
}
```

The browser sends message text to the authenticated client API over HTTP. The client service serializes the full `ChatMessage` as compact JSON, then encrypts it with a fresh AES-256-GCM key. It wraps the AES key with the server's RSA-3072 OAEP/SHA-256 public key. The server decrypts this client/server envelope; the content is not end-to-end encrypted and the server can read it before at-rest encryption.

The outer AES-GCM layer uses associated data containing `type`, `id`, `sender`, and `timestamp`. The HMAC below also authenticates the outer envelope fields.

The envelope HMAC separately canonicalizes these fields in this exact order:

```text
type
id
sender
timestamp
encrypted_key
nonce
ciphertext
```

The canonical values use compact JSON (`ensure_ascii=False`, `separators=(",", ":")`), are UTF-8 encoded, and are authenticated with the shared HMAC-SHA-256 key. The lowercase hexadecimal digest is not included in its own input.

## 15. HMAC verification

`backend/chat/crypto/hashing.py`:

- `envelope_digest` requires all seven encrypted-envelope canonical fields to exist as strings.
- Converts the received digest from hexadecimal.
- Requires exactly 64 hexadecimal characters.
- Uses `hmac.compare_digest` to reduce timing differences.
- Returns `False` on invalid field types or malformed digest data.

The server checks the HMAC before parsing/decrypting the transport envelope. It then RSA-decrypts the transport AES key and AES-GCM decrypts the inner JSON message. HMAC detects modifications and demonstrates possession of the shared HMAC key; it does not prove the `sender` identity. The authenticated client HTTP route binds the sender to the JWT before forwarding. AES-GCM authenticates the outer transport metadata and ciphertext.

Any process with the shared HMAC key can bypass the client HTTP route, create a valid transport envelope, and choose any sender name. The older `message_digest` and `verify_message_digest` helpers remain in `hashing.py`, but the live TCP path uses `envelope_digest` and `verify_envelope_digest`.

## 16. Server TCP handling

`start_tcp_server` in `backend/chat/server_tcp.py` starts `asyncio.start_server` on the configured host and port with a TLS server context. Startup fails if `TLS_CERT_FILE` or `TLS_KEY_FILE` is missing. `ServerConnection` opens a TLS client stream using the system trust store or `TLS_CA_FILE` and validates `TLS_SERVER_NAME` (defaulting to `SERVER_TCP_HOST`).

For each connection:

1. Read one framed JSON event.
2. Read `type`.
3. If `logout`, close the connection.
4. If not `message`, return `invalid_event`.
5. Verify the shared HMAC over the encrypted envelope.
6. Validate envelope fields with `EncryptedMessage`.
7. RSA-decrypt the transport AES key and authenticate/decrypt the inner JSON envelope.
8. Validate sender, text, ID, and timestamp with `ChatMessage`.
9. AES-GCM encrypt the message text at rest using `MESSAGE_STORAGE_KEY`.
10. Insert into SQLite with duplicate-ID protection.
11. Broadcast the decrypted message and metadata to server inbox WebSocket clients.
12. Return `{"type":"ack","id":"<id>"}`.

Server error responses:

| Code | Meaning |
| --- | --- |
| `invalid_event` | Event type is missing or unsupported |
| `integrity_failed` | HMAC verification or authenticated decryption failed |
| `invalid_message` | Encrypted envelope Pydantic validation failed |
| `storage_failed` | SQLAlchemy storage failure |

SQLite integrity errors are treated as successful acknowledgement because `on_conflict_do_nothing` makes duplicate UUIDs idempotent.

The server does not maintain a per-connection authenticated username or bind the TCP connection to the browser JWT.

## 17. Server storage and broadcast

`chat_controller.py` owns server message persistence and inbox WebSockets.

`store_message`:

1. Converts the aware timestamp to UTC and removes timezone metadata for SQLite.
2. Serializes the message text.
3. Encrypts that JSON payload with AES-GCM under `MESSAGE_STORAGE_KEY`.
4. Executes an SQLite insert with `on_conflict_do_nothing` and commits.
5. Reads the record back by ID, decrypts the storage layer, and returns the message for server inbox display.

`serialize_message` ensures naive database timestamps are interpreted as UTC.

The in-memory `inbox_connections` set contains connected WebSockets. `broadcast_message` sends `new_message` to a snapshot of the set and removes dead connections on `RuntimeError` or `WebSocketDisconnect`.

The WebSocket handler:

1. Accepts the connection.
2. Adds it to `inbox_connections`.
3. Reads all messages ordered by timestamp and ID.
4. Sends `history`.
5. Waits for WebSocket disconnect.
6. Removes the connection in `finally`.

The WebSocket has no authentication. It is publicly readable by any browser that can reach the server service and exposes message text and metadata.

## 18. Pydantic schemas

### Authentication

`LoginRequest`

- `username`: string, maximum 64 characters
- `password`: string, maximum 256 characters

`TokenResponse`

- `access_token`: string
- `token_type`: string
- `username`: string
- `display_name`: string

### Chat

`MessageSubmission`

- `id`: string, 1-100 characters
- `sender`: username, 1-40 characters
- `timestamp`: timezone-aware datetime
- `text`: string, 1-2000 characters

`ChatMessage`

- `id`: string, 1-100 characters
- `sender`: string, 1-40 characters
- `timestamp`: timezone-aware datetime
- `text`: string, 1-2000 characters

`EncryptedMessage` is the client-service/server TCP transport schema: it contains `id`, `sender`, `timestamp`, `encrypted_key`, `nonce`, and `ciphertext`. It carries a digest in the wire dictionary, verified by `verify_envelope_digest`.

## 19. HTTP routes

### Client service

| Route | Auth | Database | External side effect |
| --- | --- | --- | --- |
| `POST /api/login` | None | Reads `users` | Creates/replaces TCP connection |
| `GET /api/me` | Bearer JWT | None | Requires in-memory connection |
| `POST /api/logout` | Bearer JWT | None | Sends TCP logout and closes connection |
| `POST /api/messages` | Bearer JWT | None | Verifies sender, adds transport encryption/HMAC, sends to TCP |
| `GET /api/info` | None | None | Returns static service metadata |

Login HTTP status behavior:

- `401`: invalid credentials
- `503`: TCP server, public transport key, or message service unavailable

Logout uses HTTP `204`.

The `/api/me` and `/api/messages` routes validate the JWT and require an active in-memory TCP connection. Logout validates the JWT and closes the connection if present.

### Server service

| Route | Function |
| --- | --- |
| `GET /api/crypto/public-key` | Returns the RSA-OAEP-SHA256 algorithm label and server public-key PEM |
| `GET /api/info` | Returns basic server metadata |
| `WebSocket /ws/inbox` | Sends history and live updates |
| `GET /` and `/chat` | Serve the static inbox |

The transport public-key route is unauthenticated and publishes only the public key. It is not signed by a certificate authority; HTTPS or another trusted key-authentication mechanism is required against active network attackers.

## 20. Browser frontends

No frontend framework or build step exists.

### Login

`frontend/login/login.js`:

- Reads username/password.
- Posts JSON to `/api/login`.
- Stores the returned JWT in `sessionStorage`.
- Redirects to `/chat`.
- Calls `/api/me` on load if a token exists.
- Removes invalid tokens.

### Client chat

`frontend/client/app.js`:

- Redirects to `/` without a token.
- Checks `/api/me`.
- Submits message text with the authenticated username, ID, and timestamp to `POST /api/messages`.
- Displays the send result; it does not fetch message history or address another user.
- Sends logout request and clears the token.

### Server inbox

`frontend/server/app.js`:

- Opens `ws/wss` to `/ws/inbox` on the current host.
- Deduplicates messages in a `Map` by ID.
- Sorts history and updates by timestamp then ID.
- Renders sender, timestamp, and message text received from the server.
- Uses `textContent` when rendering sender/text, avoiding HTML injection in DOM construction.

## 21. Login and send sequence

```text
Browser -> POST /api/login
       -> authenticate_user(client_app.db)
       -> GET SERVER_URL/api/crypto/public-key
       -> parse server transport RSA public key
       -> open ServerConnection with transport key
       <- access token
Browser -> stores token in sessionStorage
Browser -> GET /api/me
       -> decode JWT
       -> verify username in server_connections

Browser -> create id/timestamp and submit message text to POST /api/messages
Client API -> validate sender against JWT
          -> AES-GCM/RSA encrypt transport envelope for server
          -> HMAC-SHA-256 authenticate outer envelope
          -> send encrypted length-prefixed JSON over TCP

Server TCP -> read frame
           -> verify client/server HMAC
           -> decrypt transport envelope and validate message
           -> AES-GCM encrypt text at rest using MESSAGE_STORAGE_KEY
           -> store encrypted payload in SQLite
           -> broadcast message and metadata to server inbox WebSocket
           -> return ack frame
```

The browser does not send the password after login and never sends a JWT over TCP. Message text is sent to the authenticated client service over HTTP, then encrypted for TCP transport. The server decrypts it and can read it before at-rest encryption. HTTPS is still required to protect credentials and message submissions from network attackers.

## 22. Shutdown and failure behavior

Client shutdown closes every registered TCP connection. Each connection attempts to send `logout` before closing.

Server shutdown closes the asyncio TCP server and waits for closure. Existing accepted TCP connections are not stored centrally and are managed by `handle_client`.

TCP failures:

- Failed initial login connection returns HTTP 503.
- Message send retries one reconnect.
- A second failure discards the connection and returns HTTP 503.
- The browser must log in again to create a replacement connection.

Storage failures:

- Integrity conflicts/deduplicate inserts return an acknowledgment.
- Other SQLite/SQLAlchemy errors return TCP `storage_failed`.
- The HTTP client maps unknown server errors to HTTP 502.

WebSocket failures remove only the failed connection from the broadcast set.

## 23. Security assessment

### Positive properties

- Password hashes use PBKDF2-HMAC-SHA256; bcrypt remains for migrating existing password hashes.
- JWT signatures use a persistent HS256 key.
- The client-service-to-server transport envelope uses AES-256-GCM and RSA-3072 OAEP/SHA-256.
- Both FastAPI services use HTTPS when launched with Uvicorn's `--ssl-certfile` and `--ssl-keyfile` options; the server inbox frontend selects WSS automatically when served over HTTPS.
- The internal TCP stream requires TLS 1.2 or newer with certificate-chain and hostname validation.
- This workspace's local server certificate covers `localhost` and `127.0.0.1`; its CA is trusted for the current Windows user. The generated certificates and private key remain local and ignored by Git.
- Server-side message text is encrypted at rest with AES-GCM under a separately provisioned 32-byte key.
- The client/server transport HMAC uses constant-time comparison over canonical envelope fields.
- TCP payload size is bounded.
- HMAC, JWT, and RSA key files are persistent and generated securely.
- Message IDs provide SQLite deduplication.
- JWT, HMAC, and storage keys are not hard-coded in application logic.
- CORS on the server restricts browser origins to `CLIENT_URL`.

### Missing or weak properties

- HTTPS is configured at the Uvicorn launch layer, not forced by the FastAPI app; launching either HTTP service without the TLS options exposes its traffic.
- TLS certificate issuance, renewal, and trust-store installation are deployment responsibilities. Local certificates must be trusted by both the browser and the client-service process. The local CA signing key was created in memory and not persisted; after the server certificate expires, generate and trust a replacement CA and server certificate.
- The server transport RSA endpoint does not itself authenticate the key; certificate-validated HTTPS protects its distribution, but no independent key pinning is implemented.
- No per-user TCP authentication.
- The TCP listener trusts the client service's shared HMAC key and cannot independently bind a TCP connection to a browser JWT.
- The server can read all submitted message text. Its unauthenticated WebSocket exposes message text and metadata.
- No replay protection or sequence numbers.
- No independent pinning of the server transport RSA key.
- The shared HMAC key must be securely provisioned to both services; it protects transport integrity, not user-message confidentiality.
- JWT secret rotation may invalidate existing tokens.
- HMAC key rotation invalidates transport envelopes from clients that do not share the new key.
- Losing `MESSAGE_STORAGE_KEY` makes stored encrypted message text unrecoverable; storage-key rotation requires decrypting and re-encrypting every row.
- Browser session token theft gives protected HTTP API access until expiry.
- The WebSocket inbox has no authentication and exposes message text and metadata.
- SQLite stores message IDs, sender, and timestamps in clear; message text is AES-GCM encrypted.
- Key files are plain files, and JWT/HMAC/RSA key files are not password-protected.
- No rate limiting or brute-force protection.
- No CSRF design; bearer sessionStorage and same-origin fetches reduce some browser attack classes but do not replace production security controls.
- No audit log, account lockout, key rotation API, or secure secret provisioning.
- No production certificate lifecycle or reverse-proxy/HTTPS termination configuration.

This project demonstrates TLS-protected service connections, encrypted client-to-server transport, and encrypted storage at rest, not end-to-end encryption. Metadata privacy, replay prevention, and deployment hardening remain out of scope.

## 24. Development setup

Run from the repository root. In PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python seed_users.py
```

Generate a random 32-byte storage key and place its base64 output in the protected `MESSAGE_STORAGE_KEY` environment variable or `backend/.env` for local development:

```powershell
python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Do not commit the generated value. The server will refuse startup if it is missing, malformed, or not exactly 32 decoded bytes.

Start the server:

```powershell
python -m uvicorn backend.chat.server:app --host 127.0.0.1 --port 8000 --ssl-certfile backend/tls-cert.pem --ssl-keyfile backend/tls-key.pem
```

In another terminal, start the client:

```powershell
python -m uvicorn backend.chat.client:app --host 127.0.0.1 --port 8001 --ssl-certfile backend/tls-cert.pem --ssl-keyfile backend/tls-key.pem
```

Use certificates trusted by the browser and configured in `TLS_CA_FILE`; include `localhost` and `127.0.0.1` in the certificate's Subject Alternative Names for the local URLs. Open the client at `https://localhost:8001/`. Its inbox WebSocket uses WSS, and the internal TCP connection requires TLS. The server inbox displays submitted messages and their stored history.

In Git Bash, activate the virtual environment with `source .venv/Scripts/activate`. Then use forward-slash paths:

```bash
python -m uvicorn backend.chat.server:app --host 127.0.0.1 --port 8000 --ssl-certfile backend/tls-cert.pem --ssl-keyfile backend/tls-key.pem
```

In a second Git Bash terminal:

```bash
python -m uvicorn backend.chat.client:app --host 127.0.0.1 --port 8001 --ssl-certfile backend/tls-cert.pem --ssl-keyfile backend/tls-key.pem
```

## 25. Common development operations

### Reset local users

Delete `backend/client_app.db` only when the client database is not running, then run `python seed_users.py`. This removes all client database state.

### Reset server history

Delete `backend/server_app.db` only when the server is not running. The next server startup recreates `chat_messages`.

### Rotate JWT key

Stop the client/server processes, preserve or remove the old database state as needed, replace or delete `backend/keystore/jwt_signing.key`, and restart. Existing JWTs signed with the old key become invalid.

### Rotate HMAC key

Stop both processes, replace or delete `backend/keystore/message_hmac.key`, then restart both processes. Both services must read the same key file.

### Rotate server RSA key

Stop the server and log out/reconnect all clients after rotation so they retrieve the new transport public key. Stored messages are encrypted at rest with `MESSAGE_STORAGE_KEY`, independently of the transport key. An RSA key rotation does not rotate the shared HMAC or storage keys.

### Rotate message-storage key

Stop the server, decrypt each stored `encrypted_payload` with the current `MESSAGE_STORAGE_KEY`, re-encrypt it with the new key, and only then deploy the new key. Replacing the key without re-encrypting all rows makes the message history unreadable.

### Change ports

Update `SERVER_TCP_PORT` and `SERVER_URL`/FastAPI launch arguments consistently. Uvicorn HTTP ports and the TCP port are independent.

### Change database location

Set `SERVER_DATABASE_URL` or `CLIENT_DATABASE_URL` in `backend/.env`. Use the `sqlite+aiosqlite:///` prefix for SQLite async URLs.

## 26. Testing status

Python tests run with `python -m pytest`.

Current automated cases:

- `test_client_send.py`: authenticated sender binding and encrypted server transport.
- `test_crypto_envelope.py`: client/server RSA-OAEP/AES-GCM transport envelope and HMAC/metadata tamper rejection.
- `test_server_pipeline.py`: framed TCP acceptance, encrypted-at-rest persistence, and rejection of an invalid HMAC.
- `test_storage.py`: storage-key validation, at-rest confidentiality/authentication, and encrypted message persistence.
- `test_tls.py`: TLS stream encryption, CA and hostname verification, and missing server-certificate configuration.

Last verified in the workspace: **9 Python tests passed**. Uvicorn HTTPS and TLS TCP handshake smoke tests, certificate-chain and hostname verification, and `git diff --check` passed.

## 27. Known implementation details

- The server database may contain an obsolete `users` table from an earlier implementation; current server code uses `chat_messages`.
- Server message schemas are not migrated at startup. Existing databases with obsolete message columns may fail on new inserts and require an explicit migration or reset. Existing client `users.public_key` columns are left unused. Prior browser-encrypted message payloads cannot be decrypted by the server and are omitted from its inbox if loaded into a compatible schema.
- The root `backend/app.db` is not configured as a database URL.
- `server.py` exposes `/` and `/chat` as inbox pages.
- Client and server static frontend files are served from the client service and server service respectively.
- The server's `broadcast_message` waits on WebSocket sends; slow or stalled WebSockets can delay TCP acknowledgement processing.
- WebSocket broadcasts are process-local and are not shared across multiple server processes.
- The TCP connection map is process-local and is not shared across multiple client process instances.
- A `ServerConnection` retains the transport RSA public key retrieved at login; reconnecting its TCP stream does not automatically re-fetch the key. Clients must reconnect after a server transport-key rotation.
- The server decrypts the client/server transport envelope, reads the submitted message text, and encrypts the stored text at rest with `MESSAGE_STORAGE_KEY`.
- Server WebSocket broadcasts reveal message text and metadata to any reachable browser; the endpoint is unauthenticated.
- SQLite's in-process async operations are suitable for the local demo but not horizontal scaling.
- The included key files and database files are runtime artifacts and should not be copied between installations unless deliberate key/state migration is intended.

## 28. Modification guidance

When changing authentication:

- Update `LoginRequest`, `TokenResponse`, auth service, password service, JWT service, and frontend token handling together.
- Preserve minimum JWT key size and validation behavior.
- Consider account enumeration and failed-login behavior.

When changing message transport:

- Update client API/controllers, transport envelope, `client_tcp.py`, `server_tcp.py`, `framing.py`, hashing, storage, and schemas together.
- Preserve transport AES-GCM associated-data/HMAC field order and envelope encoding, or change both ends atomically.
- Keep Pydantic message and encrypted-envelope size limits aligned with the client UI and transport frame limit.

When changing message models:

- Update `ChatMessage`, `MessageSubmission`, `ChatMessageRecord`, encrypted persistence, WebSocket serialization, and both frontends.
- Explicitly migrate existing server databases or recreate them when changing stored columns; `create_all` does not alter tables.

When changing key management:

- Ensure both processes share the final key-store location.
- Preserve exact HMAC size validation and minimum JWT key validation.
- Keep `MESSAGE_STORAGE_KEY` separately provisioned and backed up; test missing/invalid-key startup behavior and rotation.
- Protect the server transport private key and document transport/storage-key rotation effects.

When hardening the system:

- Add certificate lifecycle management and enforce TLS-enabled Uvicorn startup in deployment.
- Replace shared HMAC TCP trust with a mutually authenticated session.
- Add replay/sequence protection.
- Add per-user authorization and server-side account binding.
- Authenticate the server public key with HTTPS, pinning, or a trusted certificate mechanism.
- Replace static demo credentials and plaintext seed passwords.
- Implement a secret-management and migration strategy.
