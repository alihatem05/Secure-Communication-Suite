# Simple Chat

This project runs two independent FastAPI chat services. Each service also hosts its own browser interface; messages are plain HTTP JSON and there is no authentication or encryption.

## Run both chat services

Install the requirements:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r backend\requirements.txt
```

In separate terminals, start each service:

```powershell
py -m backend.chat.server
```

```powershell
py -m backend.chat.client
```

Open `http://127.0.0.1:8000` and `http://127.0.0.1:8001` in separate browser tabs. In each tab, enter the other service's URL in **Other user's server URL**. Set a name and send messages; the receiving tab updates automatically.

The server defaults to port `8000` and the client to port `8001`. Use `--host 0.0.0.0` to accept connections from other devices on your network, and enter a reachable URL for the other device in the chat UI.

Messages are kept in memory (up to 500 per service) and are lost when that service stops. Do not expose these services to untrusted networks or send private or sensitive information.

Run the API tests with:

```powershell
py -m pytest
```
