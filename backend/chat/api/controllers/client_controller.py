import json
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from backend.chat.client_tcp import ServerConnection, connections_lock, server_connections
from backend.chat.crypto.envelope import encrypt_message
from backend.chat.crypto.hashing import envelope_digest
from backend.chat.crypto.rsa import load_public_key
from backend.chat.crypto.auth.auth_service import authenticate_user
from backend.chat.crypto.auth.jwt import create_access_token, decode_access_token
from backend.chat.schemas.auth import LoginRequest, TokenResponse
from backend.chat.schemas.chat import MessageSubmission
from backend.config import SERVER_TCP_HOST, SERVER_TCP_PORT, SERVER_URL

router = APIRouter()
bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_username(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)):
    username = (
        decode_access_token(
            credentials.credentials,
            request.app.state.key_manager.get_or_create_secret_key("jwt_signing"),
        )
        if credentials
        else None
    )
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return username


async def _discard(username: str, connection: ServerConnection):
    async with connections_lock:
        if server_connections.get(username) is connection:
            del server_connections[username]
    await connection.close()


@router.post("/login", response_model=TokenResponse)
async def login(credentials: LoginRequest, request: Request):
    username = credentials.username.strip()
    async with request.app.state.session_factory() as session:
        user = await authenticate_user(session, username, credentials.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    access_token = create_access_token(
        username,
        request.app.state.key_manager.get_or_create_secret_key("jwt_signing"),
    )

    try:
        async with httpx.AsyncClient(
            timeout=5.0,
            verify=request.app.state.tls_context,
        ) as client:
            response = await client.get(f"{SERVER_URL}/api/crypto/public-key")
            response.raise_for_status()
            key_data = response.json()
    except (httpx.HTTPError, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The server encryption key is unavailable.",
        ) from error

    public_key_pem = key_data.get("public_key") if isinstance(key_data, dict) else None
    if not isinstance(public_key_pem, str):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The server returned an invalid encryption key.",
        )
    try:
        public_key = load_public_key(public_key_pem.encode("ascii"))
    except (UnicodeEncodeError, ValueError) as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The server returned an invalid encryption key.",
        ) from error

    connection = ServerConnection(
        SERVER_TCP_HOST,
        SERVER_TCP_PORT,
        public_key,
        request.app.state.tls_context,
    )
    try:
        await connection.connect(username)
    except ConnectionError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The server TCP listener is unavailable.",
        ) from error

    async with connections_lock:
        previous = server_connections.get(username)
        server_connections[username] = connection
    if previous is not None:
        await previous.close()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        username=username,
        display_name=user.display_name,
    )


@router.get("/me")
async def get_current_user(username: str = Depends(get_current_username)) -> dict[str, str]:
    if username not in server_connections:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Please log in again.",
        )
    return {"username": username, "display_name": username}


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(username: str = Depends(get_current_username)) -> Response:
    async with connections_lock:
        connection = server_connections.pop(username, None)
    if connection is not None:
        await connection.close()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/messages")
async def send_message(message: MessageSubmission, request: Request, username: str = Depends(get_current_username)):
    if message.sender != username:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Message sender does not match the authenticated account.",
        )
    connection = server_connections.get(username)
    if connection is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The server connection is unavailable. Please log in again.",
        )

    message_id = message.id
    timestamp = message.timestamp.isoformat()
    inner_message = message.model_dump(mode="json")
    payload = {
        "type": "message",
        "id": message_id,
        "sender": username,
        "timestamp": timestamp,
    }
    payload.update(
        encrypt_message(
            json.dumps(inner_message, ensure_ascii=False, separators=(",", ":")),
            payload,
            connection.public_key,
        )
    )
    digest = envelope_digest(
        payload,
        request.app.state.key_manager.get_or_create_secret_key("message_hmac"),
    )
    if digest is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Could not authenticate the encrypted message.",
        )
    payload["digest"] = digest

    try:
        response = await connection.request(payload)
    except ConnectionError as error:
        await _discard(username, connection)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The server connection failed. Please log in again.",
        ) from error

    if response.get("type") == "error":
        raise HTTPException(
            status_code=(
                status.HTTP_422_UNPROCESSABLE_CONTENT
                if response.get("code") in {"invalid_message", "integrity_failed"}
                else status.HTTP_502_BAD_GATEWAY
            ),
            detail=response.get("detail", "The server rejected the message."),
        )
    if response.get("id") != message_id:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="The server returned an invalid message acknowledgement.",
        )
    return {"id": message_id, "status": "sent"}