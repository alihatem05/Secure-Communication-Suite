# Web UI for the secure chat

A browser can't speak our RSA + AES-GCM TCP protocol, so the crypto stays in Python.
Each user runs a small **bridge** (`bridge.py`) on `127.0.0.1`. It wraps `ChatClient`
and serves a plain HTML/JS/CSS page (`static/`, no build step). The page talks to the
bridge with JSON, and live events (new messages, security info) come back over
Server-Sent Events. Only the Python standard library is used; there is nothing new
to install.

```
browser page  --HTTP + SSE, 127.0.0.1 only-->  bridge (ChatClient)  --secure-chat-v2 TCP-->  ChatServer
```

## Run a demo (three terminals, from the repo root)

```powershell
python app.py server                      # prints the server fingerprint
python app.py ui --port 8001              # Alice's window
python app.py ui --port 8002              # Bob's window
```

1. **Connect**: the page shows the server's fingerprint. Compare it with the one the
   server printed, then click **Pin this fingerprint**. A later connection to a
   server with a different key is refused.
2. **Register / Log in**: password-policy problems show as you type; wrong passwords
   and the lockout message come straight from `AuthService`.
3. **Chat**: add a contact by username and send. Messages arrive live, with a
   **Verified signature** badge when the RSA-PSS signature checks out.

The **security panel** on the right shows the handshake, the server fingerprint and pin
state, the AES-GCM session, frame counters, and for the last frame sent and received:
its type, JSON size vs. ciphertext size (+36 bytes: 8 counter, 12 nonce, 16 GCM tag)
and the first bytes of the ciphertext.

To show key-change detection: stop the server, move `data/keys/server.pem` and
`server.pub.pem` somewhere else, start the server again (it makes a new key), and
click Connect. The page refuses the new key.

## What the page never sees

- the session token (the bridge keeps it and adds it to each message),
- the AES session keys, any private key, or the plaintext of any frame.

## Protections in the bridge

- binds to `127.0.0.1` only;
- the `Host` header must be `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding);
- POSTs need `Content-Type: application/json`, an `X-Bridge: 1` header and a
  same-origin `Origin`, so another website can't drive the bridge (CSRF);
- strict Content-Security-Policy, no inline scripts, all text inserted with `textContent`.

## Signing keys

On login the bridge unlocks (or creates on first login) the user's RSA key pair with
`KeyManager` in `data/keys/users/`, protected by the login password, and registers
the public key with the server. The server refuses unsigned messages and checks every
signature before storing a message.

Incoming signatures are checked again here, with the sender's public key fetched from
the server. The first key seen for each contact is pinned in
`data/contacts/<username>.json`; if the server later gives a different key, the
message gets a **Sender's key changed!** badge. These are server-vouched keys with
pinning, not a full PKI: compare a contact's fingerprint with them to be sure.

## Account

- **Change password** (top right) changes it on the server, which invalidates every
  older session token, and re-encrypts the private key file with the new password.
- **Log out** ends the connection, so its session keys are discarded; the bridge then
  reconnects with a fresh handshake for the next login.
- If the session expires, the server closes the connection; the bridge reconnects
  and asks you to log in again.

## Limits

- Chat history lives in the bridge's memory: it is cleared on logout or restart (the
  server has no "fetch history" request). Messages sent while you were offline
  are still delivered at your next login.
- Restarting the server logs everyone out (new token secret each start).
