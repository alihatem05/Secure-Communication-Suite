# Secure Communication Suite - Repository Context

This document is an implementation-level reference for LLMs, maintainers, and developers modifying the repository. It describes the code as it exists in the workspace.

## 1. Purpose and scope

Secure Communication Suite is a local, two-process chat application created around a FastAPI client/server architecture. It demonstrates:

- Separated client authentication and server message storage
- PBKDF2-HMAC-SHA256 password hashing and legacy bcrypt migration
- JWT authorization
- Persistent JWT, HMAC, and RSA keys
- AES-256-GCM message encryption and authenticated decryption
- RSA-3072 OAEP/SHA-256 wrapping of per-message AES keys
- HMAC-SHA-256 integrity verification of encrypted message envelopes
- Server public-key distribution for client-side key wrapping
- Length-framed raw TCP messaging
- SQLite persistence
- Live WebSocket delivery
- Static browser frontends

The client encrypts each message for the server before TCP transmission, but the server decrypts it before storage and WebSocket broadcast. This is application-level encryption on the client-service-to-server path, not end-to-end encryption. The repository does not implement mutual TLS, passwordless authentication, multi-device synchronization, user registration, channel authorization, replay protection, or production secrets management.

Implemented security modules:

- Block cipher: AES-256-GCM encrypts each message and authenticates its metadata.
- Public-key cryptosystem: RSA-3072 OAEP/SHA-256 wraps the per-message AES key.
- Hashing and integrity: HMAC-SHA-256 authenticates encrypted envelopes; PBKDF2-HMAC-SHA-256 derives password hashes.
- Key management: JWT/HMAC secrets and the server RSA private key are persisted in the configured key store; the server public key is published for key wrapping.
- Authentication: username/password login and JWT-protected client HTTP routes.
- Internet services security: encrypted messages flow over the client-to-server TCP service; HTTP and WebSocket security still require TLS and WebSocket authorization for deployments beyond the local demo.

The included `CSE461 Project Specification.pdf` is the project specification document. Source code, configuration, and behavior in this repository should take precedence if the specification and implementation differ.

## 2. Runtime architecture

```text
+------------------+       HTTP / JSON       +--------------------+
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
+------------------+       TCP / JSON        +--------------------+
| Server inbox     | <---------------------- | Client FastAPI     |
| browser          |       WebSocket         | client_tcp.py      |
+--------+---------+                         +---------+----------+
         |                                             |
         | live history and updates                    | length-framed encrypted
         |                                             | AES-GCM/RSA JSON envelope
         v                                             v
+--------------------+                         +--------------------+
| Server FastAPI     | <---------------------- | Raw TCP listener   |
| 127.0.0.1:8000     |                         | 127.0.0.1:9000     |
+---------+----------+                         +---------+----------+
          |                                            |
          v                                            v
+--------------------+                         +--------------------+
| server_app.db      |                         | Shared HMAC key    |
| chat_messages      |                         | HMAC integrity     |
+--------------------+                         +--------------------+
```

At login, the client service fetches the server's RSA public key from `GET /api/crypto/public-key` and retains it on the user's `ServerConnection`. The client encrypts messages using that key and a new AES key per message. The server alone loads the matching RSA private key. The client and server are separate FastAPI applications and normally run in separate Uvicorn processes. They must share the key-store directory (for the HMAC and JWT key material) and configured TCP settings. The client database and server database are intentionally separate.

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
|       |   |-- envelope.py      Hybrid message encryption/decryption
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
|       |   `-- framing.py
|       |-- schemas/
|       |   |-- auth.py
|       |   `-- chat.py
`-- frontend/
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
```

Directories and files matching the Python virtual environment, SQLite databases, and key-store directory are ignored by Git. The RSA private key is runtime-generated within the ignored key-store directory. `backend/app.db` is not selected by the current database configuration.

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
| `SERVER_TCP_PORT` | `9000` | TCP listener and client destination |
| `ALGORITHM` | `HS256` | JWT signing algorithm |

`JWT_EXPIRY_MINUTES`, `CLIENT_URL`, and `SERVER_URL` are read without defaults. A complete `backend/.env` must define them or startup/URL generation can fail.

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

There is no package lock file and no frontend package/build system.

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

The client app never writes to or queries the server database.

### Server database

Default: `backend/server_app.db`.

The server app metadata is `Base` and creates the `chat_messages` table.

`ChatMessageRecord` fields:

| Column | Type | Constraints |
| --- | --- | --- |
| `id` | string(100) | Primary key |
| `sender` | string(40) | Not null |
| `text` | text | Not null |
| `timestamp` | datetime with timezone | Indexed, not null |

Timestamp storage converts aware timestamps to UTC and removes timezone metadata before SQLite inserts. Reads normalize naive timestamps to UTC.

The repository has no migration framework. Schema changes are not migrated; `create_all` only creates missing tables.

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

Both client and server call `create_application_key_manager()` during lifespan startup and use the same configured directory. The server lifespan additionally calls `get_or_create_rsa_private_key()` before starting the TCP listener. The client does not load or store the server private key; it fetches and parses the public key when a user logs in.

The JWT and HMAC files contain raw binary material; the RSA private key is PEM. None is encrypted at rest. `KEY_STORE_DIR` should not be committed or exposed. The key-store directory should be backed up consistently with issued JWTs and HMAC deployment assumptions. The server RSA key must remain stable while clients hold connections initialized with its public key.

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
4. Yield application availability.
5. Close all active TCP connections.
6. Dispose the SQLAlchemy engine.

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

There is no stream session nonce, sequence number, or timestamp authorization. Message payloads use an encrypted application-level envelope, but TCP connection setup and frame headers are not protected by TLS.

## 14. TCP message payload

The client sends this encrypted envelope over TCP:

```json
{
  "type": "message",
  "id": "<uuid4>",
  "sender": "<authenticated HTTP username>",
  "timestamp": "<UTC ISO 8601>",
  "encrypted_key": "<base64 RSA-OAEP wrapped AES key>",
  "nonce": "<base64 12-byte AES-GCM nonce>",
  "ciphertext": "<base64 ciphertext and GCM tag>",
  "digest": "<64 hex characters>"
}
```

The original plaintext is not included in the TCP envelope. It is encrypted as UTF-8 bytes with AES-256-GCM using a fresh random 32-byte AES key and a fresh 12-byte nonce per message. The GCM tag is appended to the ciphertext by the library. The per-message AES key is encrypted with the server's RSA-3072 public key using RSA-OAEP with SHA-256 for both OAEP and MGF1.

The timestamp is generated from `datetime.now(timezone.utc).isoformat()`. AES-GCM associated data authenticates these metadata fields, in this exact order:

```text
type
id
sender
timestamp
```

Canonical representation:

```python
json.dumps(values, ensure_ascii=False, separators=(",", ":"))
```

The UTF-8 encoded canonical metadata is provided to AES-GCM as associated data. It is not encrypted, but changing it causes GCM authentication to fail.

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

The server checks the HMAC before parsing/decrypting the envelope. It then RSA-decrypts the wrapped AES key and uses AES-GCM to authenticate and decrypt the message. HMAC detects modifications and demonstrates possession of the shared HMAC key; it does not prove the `sender` identity. AES-GCM also authenticates the ciphertext and associated metadata.

Any process with the shared HMAC key can create a valid envelope and choose any sender name. The older `message_digest` and `verify_message_digest` helpers remain in `hashing.py`, but the live TCP path uses `envelope_digest` and `verify_envelope_digest`.

## 16. Server TCP handling

`start_tcp_server` in `backend/chat/server_tcp.py` starts `asyncio.start_server` on the configured host and port.

For each connection:

1. Read one framed JSON event.
2. Read `type`.
3. If `logout`, close the connection.
4. If not `message`, return `invalid_event`.
5. Verify the shared HMAC over the encrypted envelope.
6. Validate envelope fields with `EncryptedMessage`.
7. RSA-decrypt the per-message AES key and AES-GCM authenticate/decrypt the text and metadata.
8. Validate the decrypted values with `IncomingMessage`.
9. Convert into `ChatMessage`.
10. Insert into SQLite with duplicate-ID protection.
11. Broadcast the stored plaintext message.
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

1. Converts aware timestamp to UTC.
2. Removes timezone metadata for SQLite.
3. Executes an SQLite insert with `on_conflict_do_nothing`.
4. Commits.
5. Reads the record back by ID.
6. Serializes it for the response/broadcast.

`serialize_message` ensures naive database timestamps are interpreted as UTC.

The in-memory `inbox_connections` set contains connected WebSockets. `broadcast_message` sends `new_message` to a snapshot of the set and removes dead connections on `RuntimeError` or `WebSocketDisconnect`.

The WebSocket handler:

1. Accepts the connection.
2. Adds it to `inbox_connections`.
3. Reads all messages ordered by timestamp and ID.
4. Sends `history`.
5. Waits for WebSocket disconnect.
6. Removes the connection in `finally`.

The WebSocket has no authentication. It is publicly readable by any browser that can reach the server service.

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

- `text`: string, minimum 1, maximum 2000

`ChatMessage`

- `id`: string, 1-100 characters
- `sender`: string, 1-40 characters
- `text`: string, 1-2000 characters
- `timestamp`: datetime

`IncomingMessage` has the same stored message fields but does not include an integrity tag.

`EncryptedMessage` contains `id`, `sender`, `timestamp`, `encrypted_key`, `nonce`, and `ciphertext`; it contains no plaintext `text` field. The transport schema permits bounded base64 strings; HMAC verification and Pydantic validation occur before cryptographic decoding/decryption. `IncomingMessage` is built only after successful AES-GCM authentication/decryption and then subjected to the existing text length validation.

## 19. HTTP routes

### Client service

| Route | Auth | Database | External side effect |
| --- | --- | --- | --- |
| `POST /api/login` | None | Reads `users` | Creates/replaces TCP connection |
| `GET /api/me` | Bearer JWT | None | Requires in-memory connection |
| `POST /api/logout` | Bearer JWT | None | Sends TCP logout and closes connection |
| `POST /api/messages` | Bearer JWT | None | Encrypts message, wraps AES key, generates envelope HMAC, and sends to TCP server |
| `GET /api/info` | None | None | Returns static service metadata |

Login HTTP status behavior:

- `401`: invalid credentials
- `503`: TCP server or public encryption key unavailable/invalid

Logout uses HTTP `204`.

Protected routes validate both the JWT and the current in-memory TCP connection state.

### Server service

| Route | Function |
| --- | --- |
| `GET /api/messages` | Returns messages ordered by timestamp and ID |
| `GET /api/crypto/public-key` | Returns the RSA-OAEP-SHA256 algorithm label and server public-key PEM |
| `GET /api/info` | Returns basic server metadata |
| `WebSocket /ws/inbox` | Sends history and live updates |
| `GET /` and `/chat` | Serve the static inbox |

The public-key route is unauthenticated and publishes only the public key. It is not a trusted key-authentication mechanism on its own; use HTTPS or a separate trusted distribution/pinning method outside the local demonstration.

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
- Loads `/api/info`.
- Posts `{text}` to `/api/messages`.
- Uses bearer authorization.
- Sends logout request and clears the token.

The frontend is not responsible for generating message IDs, timestamps, encrypting content, or calculating HMAC digests. Encryption, public-key retrieval, and envelope authentication take place in the client service.

### Server inbox

`frontend/server/app.js`:

- Opens `ws/wss` to `/ws/inbox` on the current host.
- Deduplicates messages in a `Map` by ID.
- Sorts history and updates by timestamp then ID.
- Renders history and live `new_message` events.
- Uses `textContent` when rendering sender/text, avoiding HTML injection in DOM construction.

## 21. End-to-end login and send sequence

```text
Browser -> POST /api/login
       -> authenticate_user(client_app.db)
       -> GET SERVER_URL/api/crypto/public-key
       -> parse server RSA public key
       -> open ServerConnection with public key
       <- access token
Browser -> stores token in sessionStorage
Browser -> GET /api/me
       -> decode JWT
       -> verify username in server_connections

Browser -> POST /api/messages + bearer token
       -> decode JWT
       -> lookup ServerConnection
       -> create id/timestamp
       -> generate per-message AES-256 key and nonce
       -> AES-GCM encrypt text; authenticate metadata as associated data
       -> RSA-OAEP/SHA-256 wrap AES key
       -> HMAC canonical encrypted envelope
       -> send encrypted length-prefixed JSON over TCP

Server TCP -> read frame
           -> verify shared envelope HMAC
           -> validate EncryptedMessage
           -> RSA-OAEP decrypt AES key
           -> AES-GCM authenticate and decrypt message
           -> validate IncomingMessage
           -> SQL insert
           -> broadcast WebSocket event
           -> return ack frame

Browser inbox -> receives history or new_message
```

The browser never sends the password after login and never sends a direct JWT over TCP. Plaintext is sent from the browser to the client HTTP service and is therefore only protected by HTTPS if TLS is configured; the encrypted envelope is used from the client service to the server TCP listener.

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
- Each TCP message uses a fresh AES-256 key and AES-GCM authentication.
- AES keys are wrapped using RSA-3072 OAEP/SHA-256; only the server loads the corresponding private key.
- HMAC verification uses constant-time comparison over canonical encrypted-envelope fields.
- TCP payload size is bounded.
- HMAC, JWT, and RSA key files are persistent and generated securely.
- Message IDs provide SQLite deduplication.
- JWT and HMAC keys are not hard-coded in application logic.
- CORS on the server restricts browser origins to `CLIENT_URL`.

### Missing or weak properties

- No TLS for HTTP, TCP, or WebSocket in local configuration.
- Browser-to-client HTTP traffic and server public-key retrieval are not protected by TLS in local configuration. The TCP message envelope protects message contents in transit between the client service and server, but TCP frame metadata and connection setup are not protected by TLS.
- The public RSA key endpoint does not itself authenticate the key. Without HTTPS or another trusted key-pinning channel, an active network attacker could substitute a key and read/modify messages.
- No per-user TCP authentication.
- Sender names are accepted from the client payload rather than an authenticated TCP session.
- No end-to-end encryption: the server decrypts messages before database storage and inbox broadcasting.
- No replay protection or sequence numbers.
- No certificate authority or signed server-key identity.
- The shared HMAC key must be securely provisioned to both services; RSA public-key distribution does not replace this shared integrity key.
- JWT secret rotation may invalidate existing tokens.
- HMAC key rotation invalidates in-flight/externally replayed messages.
- Browser session token theft gives protected HTTP API access until expiry.
- WebSocket inbox has no authentication.
- SQLite stores decrypted messages and password hashes locally as plain database data.
- Key files are plain files, and JWT/HMAC/RSA key files are not password-protected.
- No rate limiting or brute-force protection.
- No CSRF design; bearer sessionStorage and same-origin fetches reduce some browser attack classes but do not replace production security controls.
- No audit log, account lockout, key rotation API, or secure secret provisioning.
- No production deployment configuration or HTTPS termination.

This suite should not be described as end-to-end secure or as a production secure messenger.

## 24. Development setup

Run from the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements.txt
python seed_users.py
```

Start server:

```powershell
python -m uvicorn backend.chat.server:app --host 127.0.0.1 --port 8000
```

Start client:

```powershell
python -m uvicorn backend.chat.client:app --host 127.0.0.1 --port 8001
```

Open the server inbox separately from the client chat browser to observe WebSocket updates.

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

Stop the server and log out/reconnect all clients after rotation so they retrieve the new public key. Back up or replace `backend/keystore/server_rsa_private.pem` only as part of a planned rotation; messages already stored are plaintext and do not depend on this key. An RSA key rotation does not rotate the shared HMAC key.

### Change ports

Update `SERVER_TCP_PORT` and `SERVER_URL`/FastAPI launch arguments consistently. Uvicorn HTTP ports and the TCP port are independent.

### Change database location

Set `SERVER_DATABASE_URL` or `CLIENT_DATABASE_URL` in `backend/.env`. Use the `sqlite+aiosqlite:///` prefix for SQLite async URLs.

## 26. Testing status

`backend/requirements.txt` includes pytest, but the repository currently has no maintained automated test suite. `.pytest_cache` may exist locally and is ignored. Key and protocol behavior should be covered by tests before refactoring, especially:

- Key generation and validation
- AES-GCM encrypt/decrypt round trips and ciphertext/metadata tampering
- RSA-OAEP key wrapping, public-key distribution, and private-key persistence
- Encrypted-envelope HMAC canonicalization and tampering
- JWT expiry and key rotation
- PBKDF2-HMAC-SHA256 hashing and password-policy enforcement
- Legacy bcrypt hash migration on successful login
- Canonical HMAC calculation for encrypted envelopes
- HMAC tampering
- Frame size limits
- Partial/incomplete frames
- TCP reconnect behavior
- Duplicate message IDs
- WebSocket history/broadcast behavior
- Database timestamp normalization

## 27. Known implementation details

- The server database may contain an obsolete `users` table from an earlier implementation; current server code uses `chat_messages`.
- The root `backend/app.db` is not configured as a database URL.
- `server.py` exposes `/` and `/chat` as inbox pages.
- Client and server static frontend files are served from the client service and server service respectively.
- The server's `broadcast_message` waits on WebSocket sends; slow or stalled WebSockets can delay TCP acknowledgement processing.
- WebSocket broadcasts are process-local and are not shared across multiple server processes.
- The TCP connection map is process-local and is not shared across multiple client process instances.
- A `ServerConnection` retains the RSA public key retrieved at login; reconnecting its TCP stream does not automatically re-fetch the key. Clients must reconnect after a server RSA key rotation.
- The server decrypts each accepted envelope before inserting it into SQLite or broadcasting it; confidentiality is not preserved at rest or at the server inbox.
- SQLite's in-process async operations are suitable for the local demo but not horizontal scaling.
- The included key files and database files are runtime artifacts and should not be copied between installations unless deliberate key/state migration is intended.

## 28. Modification guidance

When changing authentication:

- Update `LoginRequest`, `TokenResponse`, auth service, password service, JWT service, and frontend token handling together.
- Preserve minimum JWT key size and validation behavior.
- Consider account enumeration and failed-login behavior.

When changing message transport:

- Update the client controller/envelope, `client_tcp.py`, `server_tcp.py`, `framing.py`, hashing, and schemas together.
- Preserve frame framing, AES-GCM associated-data field order, envelope-HMAC field order, and envelope field encoding, or change both ends atomically.
- Keep Pydantic schema limits and server validation aligned with HTTP text limits and the encryption envelope sizes.

When changing message models:

- Update `ChatMessage`, `IncomingMessage`, `ChatMessageRecord`, persistence, WebSocket serialization, and frontend rendering.
- Add migrations if replacing `create_all` schema evolution.

When changing key management:

- Ensure both processes share the final key-store location.
- Preserve exact HMAC size validation and minimum JWT key validation.
- Protect the server RSA private key and distribute only its public key to the client service.
- Document key rotation because existing JWTs, HMAC verification, and connected clients' cached public keys may be affected.

When hardening the system:

- Add TLS for TCP/HTTP/WebSocket.
- Replace shared HMAC-only TCP trust with a real session handshake.
- Add replay/sequence protection.
- Add per-user authorization and server-side account binding.
- Encrypt message storage or implement end-to-end encryption intentionally; the current server decrypts before storage and broadcast.
- Authenticate the server public key with HTTPS, pinning, or a trusted certificate mechanism.
- Replace static demo credentials and plaintext seed passwords.
- Implement a secret-management and migration strategy.
