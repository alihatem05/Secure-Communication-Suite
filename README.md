# Secure Communication Suite

A secure chat application in Python for **CSE461: Cryptography and Security**
(Ain Shams University, Fall 2026). Users register and log in with a password, connect
to a chat server over an encrypted and authenticated channel, and send each other
signed messages that are stored encrypted on the server.

Everything is built on `pycryptodome` and the Python standard library.

---

## Contents

- [How the project meets the spec](#how-the-project-meets-the-spec)
- [AES-GCM instead of the spec's EAX example](#aes-gcm-instead-of-the-specs-eax-example)
- [Architecture](#architecture)
- [Handshake](#handshake)
- [Security design](#security-design)
- [Setup](#setup)
- [Running the app](#running-the-app)
- [Demo walkthrough](#demo-walkthrough)
- [Running the tests](#running-the-tests)
- [Project layout](#project-layout)
- [Known limitations](#known-limitations)

---

## How the project meets the spec

The CSE461 spec asks for six modules. Each one lives in its own package under `src/`.

| # | Spec module | What we use | Files |
|---|-------------|-------------|-------|
| 1 | Block cipher | AES-256-GCM (authenticated encryption) | `src/crypto/block_cipher.py` |
| 2 | Public key cryptosystem | RSA-2048, OAEP for encryption and PSS for signatures | `src/crypto/public_key.py` |
| 3 | Hashing | SHA-256, HMAC-SHA256 and key fingerprints | `src/crypto/hashing.py` |
| 4 | Key management | Password-protected RSA key storage and RSA key exchange for AES session keys | `src/keys/key_manager.py`, `src/keys/key_exchange.py` |
| 5 | Authentication | PBKDF2 password hashing, password policy, lockout and signed session tokens | `src/authentication/` (`auth_service.py`, `password_utils.py`, `user_store.py`) |
| 6 | Internet services security | Encrypted TCP protocol, chat server and client, encrypted message storage and web UI | `src/net/` (`protocol.py`, `secure_channel.py`, `server.py`, `client.py`), `src/storage/message_store.py`, `src/ui/` |

How it covers the user stories:

| User story | Where |
|------------|-------|
| Encrypt my messages with a block cipher | Every frame after the handshake is sealed with AES-256-GCM (`net/protocol.py`) |
| Share keys with public key crypto | The AES session key is wrapped with the server's RSA key using OAEP (`keys/key_exchange.py`) |
| Verify message integrity with hashing | The GCM tag protects every frame. Messages are signed with RSA-PSS over SHA-256 |
| Manage my keys securely | `KeyManager` stores private keys encrypted with the owner's password (`keys/key_manager.py`) |
| Authenticate myself | Password login with PBKDF2, lockout and session tokens (`authentication/`) |
| Secure internet services | The chat server and client use all of the modules above together (`net/`, `storage/`, `ui/`) |

---

## AES-GCM instead of the spec's EAX example

The spec shows an `EncryptionWorker` thread that reads plaintext from one queue,
encrypts it with `AES.MODE_EAX` and puts `(ciphertext, tag)` on another queue. We keep
the idea (authenticated AES encryption, done off the main thread) but build it
differently:

- **AES-256-GCM instead of EAX.** Both are authenticated modes, so both detect
  tampering. GCM is one of the standard ciphers in TLS 1.3 and is usually faster. We also use a
  256-bit key, where the example uses 128 bits.
- **A fresh nonce for every message.** The example makes one cipher object and reuses
  it for every message. pycryptodome refuses a second `encrypt_and_digest()` on the
  same object (it raises `TypeError`). The example also never saves the nonce, so the
  receiver couldn't decrypt. `crypto/block_cipher.py` makes a new cipher with a
  random 12-byte nonce on every call and returns `nonce + tag + ciphertext`.
- **Threads instead of queues.** The server runs one thread per client
  (`net/server.py`). Each thread encrypts and decrypts its own frames, so no shared
  worker queue is needed. In the UI, the bridge does the crypto in Python and the
  page receives the results over a server-sent event stream.

---

## Architecture

```
 ┌───────────────┐   HTTP + SSE    ┌────────────────────┐
 │ Browser page  │ ◄─────────────► │  UI bridge         │      one per user,
 │ (src/ui/      │  127.0.0.1 only │  (src/ui/bridge.py)│      e.g. :8001 Alice,
 │  static/)     │                 │  wraps ChatClient  │           :8002 Bob
 └───────────────┘                 └─────────┬──────────┘
                                             │  secure-chat-v1 over TCP
                                             │  (RSA handshake, then AES-256-GCM frames)
                                             ▼
                          ┌──────────────────────────────────────┐
                          │  ChatServer  (src/net/server.py)     │
                          │   ├─ AuthService   → data/users.json │
                          │   ├─ MessageStore  → data/messages.db│
                          │   │                  (bodies AES-GCM)│
                          │   └─ KeyManager    → data/keys/      │
                          └──────────────────────────────────────┘
```

- **`crypto/`** holds the building blocks: AES-GCM, RSA and SHA-256/HMAC.
- **`keys/`** stores RSA key pairs on disk and exchanges AES session keys.
- **`authentication/`** handles registration, login, password changes and tokens.
- **`net/`** has the wire protocol, the handshake, the server and a command-line client.
- **`storage/`** keeps messages in SQLite, with each message body encrypted.
- **`ui/`** is a small local web app. A browser can't run our TCP protocol, so a
  Python bridge does all the crypto and the page only shows the results.

---

## Handshake

```
client                                              server
  │ ── HELLO {version, nonce_c} ──────────────────────► │
  │ ◄───────── HELLO {public_key, fingerprint, nonce_s} │
  │                                                     │
  │  client computes the fingerprint itself and         │
  │  compares it with the pinned value, if it has one   │
  │                                                     │
  │ ── KEY_EXCHANGE {offer} ──────────────────────────► │  offer = AES-256 session key
  │                                                     │  wrapped with RSA-OAEP, with context
  │                                                     │  "secure-chat-v1|fp|nonce_c|nonce_s"
  │ ◄═══════════ KEY_EXCHANGE {status: ok} ════════════ │  first encrypted frame (key confirmation)
  │                                                     │
  │ ═══ AUTH register / login (encrypted) ════════════► │  password checked by AuthService
  │ ◄══════════════════════ AUTH {status: ok, token} ══ │
  │                                                     │
  │ ═══ MSG {token, to, body, signature,             ═► │  stored encrypted, then pushed
  │          msg_id, signed_at}                         │  to the recipient if they're online
  │ ◄═ MSG {from, to, body, signature, msg_id, ...} ═══ │
  │                                                     │
  │ ═══ PING (every 20 s, no reply) ══════════════════► │  keeps the session open
```

`──►` is plaintext and `══►` is encrypted with AES-256-GCM.
The two nonces make every handshake unique, so a key offer recorded from an old
connection can't be replayed in a new one.

---

## Security design

### Encryption: AES-256-GCM
- Every frame after the handshake is encrypted and authenticated with AES-256-GCM,
  using a fresh random 12-byte nonce and a 16-byte tag.
- Each direction (client→server and server→client) gets its own key, derived from
  the session key with HMAC-SHA256.
- A tampered frame fails the GCM tag check and closes the connection.

### Public key crypto: RSA-2048
- **OAEP (SHA-256)** wraps the AES session key during the handshake, so only the
  server's private key can unwrap it.
- **PSS (SHA-256)** signs chat messages. The signature covers the sender, the
  recipient, the body, a random message ID and the time it was signed (see
  [Replay protection for signed messages](#replay-protection-for-signed-messages)).
  The receiver checks it with the sender's public key, and the UI shows a
  **Verified signature** badge.

### Hashing: SHA-256 and HMAC
- SHA-256 is used for signatures and for key **fingerprints** (the short
  `ab12:cd34:…` codes that users compare).
- HMAC-SHA256 derives the per-direction keys and signs session tokens.
- Every HMAC check uses a constant-time comparison.

### Usernames
- A username is trimmed and lowercased first, so `Alice` and `alice` are the same
  account.
- It must then match `^[a-z0-9_.-]{3,32}$`: 3 to 32 characters, using only `a-z`,
  `0-9`, `_`, `.` and `-`. Anything else is refused with `InvalidUsername`.
- This blocks look-alike Unicode names (a full-width or Cyrillic "alice"), and names
  like `../x` that could escape a folder when used as a file name.
- Register, login and password change all use the same rule
  (`normalize_username()` and `USERNAME_RULE` in `authentication/auth_service.py`).

### Passwords: PBKDF2-HMAC-SHA256
- Passwords are hashed with PBKDF2 at **600,000 iterations** (the OWASP value) and a
  random 16-byte salt for each user. The plaintext password is never stored.
- The password policy follows NIST SP 800-63B: at least 15 characters, a list of
  common passwords that are refused, no very repetitive passwords, and the password
  can't contain the username.
- **Lockout:** after 5 wrong passwords the account is locked for 5 minutes.
- A login for a username that doesn't exist takes as long as one for a real user, so
  timing can't reveal which usernames exist.

### Session tokens with session versions
- After login, the server issues a token signed with HMAC-SHA256. It expires after
  1 hour and has a random ID, so logging out revokes that one token.
- Each token carries the user's **session version**. Changing the password raises the
  version, which invalidates every old token at once.
- The server checks the token on every message, and the sender is always the user
  who logged in on that connection.

### Encryption at rest
- Message bodies are stored in SQLite encrypted with AES-256-GCM under a separate
  **storage key** (`data/storage.key`), so the database file alone reveals no text.
- Sender, recipient and time go into the GCM associated data, so moving an encrypted
  body to another row is detected.
- Private RSA keys are stored encrypted with their owner's password (PKCS#8, scrypt
  and AES-256-CBC).
- `data/` is in `.gitignore`, so users, keys and messages are never committed.

### Replay protection: per-frame counters
- Every encrypted frame carries an 8-byte counter that is also authenticated as
  associated data.
- The receiver only accepts the exact next counter, so a replayed, dropped or
  reordered frame is rejected. A frame reflected back to its sender also fails,
  because each direction has its own key.

### Replay protection for signed messages
The frame counters only protect one connection. A signed message is stored and
delivered again later (for example to an offline user), so it needs its own
protection, or someone with database access could re-insert an old signed message.
This is in `net/client.py`:
- `sign_message()` adds a random 128-bit **`msg_id`** and a **`signed_at`** timestamp,
  and both are covered by the signature. Changing either one breaks the signature.
- `ReplayGuard` checks every message whose signature is valid:
  - **Stale:** a message signed more than **7 days** ago, or more than **5 minutes**
    in the future (to allow for clock differences), is refused.
  - **Replayed:** a `msg_id` that was already accepted is refused.
  - It remembers at most **10,000** IDs per user, and forgets IDs older than 7 days,
    because those are refused by their timestamp anyway.
- **It survives restarts.** The web UI keeps one guard per user and saves its seen IDs
  to `data/seen/<username>.json` after each accepted message. It writes a temp file
  first and then swaps it in, so a crash can't leave a half-written file. If the file
  is corrupted, the guard starts empty and the UI shows a warning.
- The UI shows a red **replayed**, **stale** or **invalid** badge. A copy addressed to
  another user is also marked **invalid**, because the signature covers the recipient.
- The server stores `msg_id` and `signed_at` with each message, so offline delivery
  keeps them. An older `messages.db` gets the two new columns on its next start.

### Server robustness
These settings are in `net/server.py`, and all of them can be changed on `ChatServer`:
- **Timeouts.**
  - A connection that hasn't logged in is closed after **30 s** with no frame
    (`auth_timeout`). This frees its slot (the server allows 100 clients at once).
  - A logged-in session is closed after **10 minutes** idle (`idle_timeout`).
  - A single send, or a frame that has only partly arrived, may take at most **10 s**
    (`io_timeout`).
- **Keep-alive.** The web UI and the command-line client send a `PING` every 20 s.
  The server accepts it without replying, so an open session isn't closed for being
  idle.
- **Storage errors.** If SQLite or the message store fails, only that one request
  gets an error reply ("message storage error, try again"). The connection stays
  open.
- **A stored message that can't be decrypted** is logged and skipped at login, so it
  can't block the messages after it.
- **Sending outside the lock.** The shared lock only covers finding who is online.
  Sending happens after the lock is released, so one slow recipient can't hold up
  messages to anyone else. A recipient that stops reading is disconnected after
  `io_timeout`.
- **Exactly-once delivery.** Each message is claimed in the database before it is sent
  (`claim_delivery`). If live delivery and a login happen at the same moment, it
  still goes out only once. If the send fails, the message is released again
  (`release_delivery`) and delivered at the next login.

### Server authentication: fingerprint pinning
- The client computes the server's fingerprint from the public key itself rather
  than trusting the value the server sends.
- In the UI you compare it with the one the server printed and click
  **Pin this fingerprint**. Pins are saved in `data/known_servers.json`.
- If the server's key changes later, the connection is refused.

### Web UI hardening
- The bridge listens on `127.0.0.1` only and checks the `Host` header, which
  protects against DNS rebinding.
- POST requests need JSON, an `X-Bridge: 1` header and a same-origin `Origin`, which
  protects against CSRF.
- The page uses a strict Content-Security-Policy and inserts all text with `textContent`.
- The page never sees the session token, the AES session keys or any private key.

---

## Setup

You need Python **3.10 or newer**.

```powershell
git clone <repo-url>
cd Secure-Communication-Suite
python -m pip install -r requirements.txt
```

`requirements.txt` only lists `pycryptodome` (the crypto) and `pytest` (the tests).

---

## Running the app

Run every command from the repository root.

| Command | What it does |
|---------|--------------|
| `python app.py server` | Starts the chat server on `127.0.0.1:5000`. It asks for the server key password (or reads `SECURE_CHAT_SERVER_PASSWORD`) and prints the server fingerprint. |
| `python app.py server --port 6000` | Same, on another port. |
| `python app.py ui --port 8001` | Starts one user's web UI on `http://127.0.0.1:8001/` and opens the browser. |
| `python app.py ui --port 8002 --server-port 6000` | A second user, connecting to a server on port 6000. |
| `python app.py ui --port 8001 --no-browser` | Doesn't open a browser tab. |
| `python app.py client` | The plain command-line client. |

On the first start, the server creates its RSA key in `data/keys/server.pem`, encrypted
with the password you type. Use the same password on later starts.

The command-line client (`python app.py client`, options `--host`, `--port` and
`--fingerprint` for pinning) asks for a username and a password, then reads lines
like `bob: hello`. It handles errors without a crash:
- If the server is down, or the pinned fingerprint doesn't match, it prints
  `could not connect to ...` and exits with code 1.
- A wrong password, a locked account or a weak password at registration prints
  `error: ...` and exits with code 1.
- A line without `recipient: message` prints the expected format and keeps going.
  An error for one message, such as an unknown recipient, is printed and the client
  keeps going.
- An empty line, Ctrl+D, Ctrl+Z or Ctrl+C quits cleanly. If the server closes the
  connection while you send, the client says so and quits.

---

## Demo walkthrough

Open three terminals in the repository root:

```powershell
python app.py server              # terminal 1: note the fingerprint it prints
python app.py ui --port 8001      # terminal 2: Alice
python app.py ui --port 8002      # terminal 3: Bob
```

1. **Connect.** Each page shows the server's fingerprint. Check that it matches the one
   in terminal 1, then click **Pin this fingerprint**.
2. **Register and log in.** Register `alice` in one window and `bob` in the other. A
   weak password shows its problems as you type. After 5 wrong passwords, the account
   is locked.
3. **Chat.** Add the other user as a contact and send a message. It arrives straight
   away with a **Verified signature** badge.
4. **Watch the security panel** on the right. It shows the handshake, the pinned
   fingerprint, the AES-GCM session and the frame counters. For the last frame it also
   shows the JSON size next to the ciphertext size (+36 bytes: 8 for the counter, 12
   for the nonce and 16 for the tag), and the first bytes of the ciphertext.
5. **Key-change detection.** Stop the server and move `data/keys/server.pem` and
   `data/keys/server.pub.pem` somewhere else. Start the server again (it creates a new
   key) and click **Connect**. The page refuses the new key.

---

## Running the tests

```powershell
python -m pytest -q
```

Expected result: **228 passed** (about 30 seconds).

| Test file | Tests | Covers |
|-----------|------:|--------|
| `tests/test_app.py` | 12 | The `app.py` launcher: each mode, its options, help and bad arguments |
| `tests/test_authentication.py` | 58 | Hashing, password policy, username rules, lockout, tokens, password change, user store |
| `tests/test_cli_client.py` | 11 | Command-line client: register, login, chat, error messages, quitting, unreachable server, wrong fingerprint |
| `tests/test_crypto.py` | 14 | AES-GCM, RSA OAEP and PSS, SHA-256 and HMAC |
| `tests/test_key_exchange.py` | 13 | Session key offers, signatures, context binding and tampering |
| `tests/test_key_manager.py` | 12 | Encrypted key storage, wrong passwords, unsafe usernames |
| `tests/test_lockout_network.py` | 5 | Lockout over real connections: 5 failures, lock on every connection, reset, parallel attempts |
| `tests/test_message_store.py` | 9 | Encryption at rest, moved or tampered rows, signature fields, upgrading an old database |
| `tests/test_protocol.py` | 21 | Framing, size limits, counters, replay and reorder |
| `tests/test_secure_channel.py` | 11 | Handshake, pinning, forged and replayed offers |
| `tests/test_server_integration.py` | 11 | Full server and client: register, login, chat, offline delivery, signed messages and their replay |
| `tests/test_server_robustness.py` | 11 | Storage errors, unreadable rows, stuck recipients, send-once delivery, timeouts, PING |
| `tests/test_signatures.py` | 18 | Message IDs and timestamps, replayed, stale and future messages, the seen-ID limit, saving and loading the seen file |
| `tests/test_ui_bridge.py` | 22 | Web bridge: pinning, CSRF and Host checks, chat flow, replay badges, seen file after restart |
| **Total** | **228** | |

The tests use a low PBKDF2 iteration count and temporary folders, so they're fast
and never touch your real `data/` folder.

---

## Project layout

```
Secure-Communication-Suite/
├── app.py                     Launcher: server, ui, client
├── requirements.txt
├── README.md
├── .gitignore                 ignores data/, caches, venvs
├── src/
│   ├── crypto/
│   │   ├── block_cipher.py    AES-256-GCM
│   │   ├── public_key.py      RSA-2048 OAEP and PSS
│   │   └── hashing.py         SHA-256, HMAC, fingerprints
│   ├── keys/
│   │   ├── key_manager.py     Password-protected RSA key storage
│   │   └── key_exchange.py    RSA-wrapped AES session keys
│   ├── authentication/
│   │   ├── auth_service.py    Register, login, lockout, tokens
│   │   ├── password_utils.py  PBKDF2 hashing and password policy
│   │   └── user_store.py      Users in data/users.json
│   ├── net/
│   │   ├── protocol.py        Framing, messages, encrypted frames
│   │   ├── secure_channel.py  Handshake and encrypted channel
│   │   ├── server.py          Threaded chat server
│   │   └── client.py          Chat client and command-line client
│   ├── storage/
│   │   └── message_store.py   SQLite storage, bodies encrypted
│   └── ui/
│       ├── bridge.py          Local web bridge (HTTP + SSE)
│       ├── README.md          UI details
│       └── static/            index.html, app.js, style.css
├── tests/                     228 tests in 14 files (see above)
├── CSE461 Project Specification.pdf
└── data/                      Created at runtime, not committed:
                               users.json, messages.db, storage.key,
                               keys/, known_servers.json, seen/
```

---

## Known limitations

- **Trust on first use.** The first time you connect, nothing proves the server's key
  is genuine except comparing the fingerprint yourself. Until it's pinned, a
  man-in-the-middle could present its own key. Real systems fix this with
  certificates from a certificate authority.
- **One server process.** Online users live in the server's memory, so the server
  can't be split across several processes or machines. Restarting it logs everyone
  out, because each start creates a new token secret.
- **History lasts for the session.** The UI keeps chat history in the bridge's memory,
  so it's cleared on logout or restart. Messages sent while you were offline are
  still delivered at your next login.
- **Public keys come from a shared folder.** For the demo, both users run from the
  same repository, so signatures are checked against public keys in `data/keys/users/`.
  On separate machines you would exchange public keys and compare fingerprints out
  of band.
- **Signed messages from the web UI only.** The command-line client sends unsigned
  messages and doesn't check signatures on what it receives. It's still encrypted
  on the wire and at rest. Use the web UI to see signatures and replay checks.
- **The replay list has limits.** Each user remembers at most 10,000 message IDs from
  the last 7 days. A signed message older than 7 days is refused by its timestamp
  anyway. If `data/seen/<user>.json` is deleted or corrupted, replays of messages
  from before that point aren't caught (the UI warns when the file is corrupted).
- **No forward secrecy.** Session keys are wrapped with the server's long-term RSA
  key. If that key leaked, recorded sessions could be decrypted. An ephemeral
  Diffie-Hellman exchange would fix this.
