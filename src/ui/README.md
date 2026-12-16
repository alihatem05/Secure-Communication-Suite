# Web UI for the secure chat

A browser can't speak our RSA + AES-GCM TCP protocol, so the crypto stays in Python.
Each user runs a small **bridge** (`bridge.py`) on `127.0.0.1`. It wraps `ChatClient`
and serves a plain HTML/JS/CSS page (`static/`, no build step). The page talks to the
bridge with JSON, and live events (new messages, security info) come back over
Server-Sent Events. Only the Python standard library is used; there is nothing new
to install.

```
browser page  --HTTP + SSE, 127.0.0.1 only-->  bridge (ChatClient)  --secure-chat-v1 TCP-->  ChatServer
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
`KeyManager` in `data/keys/users/`, protected by the login password. Incoming
signatures are checked with the sender's public key from that folder. That works
because both users run from the same repo in the demo. With separate machines you
would exchange public keys, and compare fingerprints, out of band.

## Limits

- Chat history lives in the bridge's memory: it is cleared on logout or restart (the
  server has no "fetch history" request). Messages sent while you were offline
  are still delivered at your next login.
- Restarting the server logs everyone out (new token secret each start).
