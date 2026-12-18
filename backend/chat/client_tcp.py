import asyncio
import ssl
from asyncio import StreamReader, StreamWriter
from typing import Any
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from backend.chat.net.framing import recv_json, send_json
from backend.chat.net.tls import create_client_context
from backend.config import TLS_CA_FILE, TLS_SERVER_NAME

TIMEOUT = 10.0

class ServerConnection:
    def __init__(
        self,
        host: str,
        port: int,
        public_key: RSAPublicKey,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self.host = host
        self.port = port
        self.public_key = public_key
        self.reader: StreamReader | None = None
        self.writer: StreamWriter | None = None
        self.username: str | None = None
        self._lock = asyncio.Lock()
        self._ssl_context = ssl_context or create_client_context(TLS_CA_FILE)
        self._server_hostname = TLS_SERVER_NAME or host

    async def _open(self):
        if self.writer is not None and not self.writer.is_closing():
            return
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(
                self.host,
                self.port,
                ssl=self._ssl_context,
                server_hostname=self._server_hostname,
                ssl_handshake_timeout=TIMEOUT,
            ),
            TIMEOUT,
        )

    async def connect(self, username: str):
        async with self._lock:
            self.username = username
            try:
                await self._open()
            except (OSError, TimeoutError) as error:
                self.username = None
                await self._drop()
                raise ConnectionError("Could not connect to the server.") from error

    async def _drop(self):
        writer, self.reader, self.writer = self.writer, None, None
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def request(self, payload: dict[str, Any]):
        async with self._lock:
            if self.username is None:
                raise ConnectionError("This server connection is not associated with a user.")
            for attempt in (0, 1):
                try:
                    if self.writer is None or self.writer.is_closing():
                        await self._open()
                    if self.writer is None or self.reader is None:
                        raise ConnectionError("TCP connection is not open.")
                    await send_json(self.writer, payload)
                    response = await asyncio.wait_for(
                        recv_json(self.reader),
                        TIMEOUT,
                    )
                    if isinstance(response, dict) and response.get("type") in {"ack", "error"}:
                        return response
                    raise ConnectionError("Unexpected message response from server.")
                except (ConnectionError, OSError, TimeoutError, ValueError) as error:
                    await self._drop()
                    if attempt:
                        raise ConnectionError("Server connection failed after reconnect.") from error
            raise ConnectionError("Server connection failed.")

    async def close(self):
        async with self._lock:
            if self.writer is not None and not self.writer.is_closing():
                try:
                    await send_json(self.writer, {"type": "logout"})
                except OSError:
                    pass
            self.username = None
            await self._drop()


server_connections: dict[str, ServerConnection] = {}
connections_lock = asyncio.Lock()


async def close_all_connections():
    async with connections_lock:
        connections = list(server_connections.values())
        server_connections.clear()
    for connection in connections:
        await connection.close()