import asyncio
import json
import struct
from typing import Any


async def send_frame(writer: asyncio.StreamWriter, data: bytes):
    writer.write(struct.pack(">I", len(data)) + data)
    await writer.drain()


async def recv_frame(reader: asyncio.StreamReader, max_size: int = 1_000_000) -> bytes:
    try:
        header = await reader.readexactly(4)
    except asyncio.IncompleteReadError as error:
        raise ConnectionError("Connection closed while reading frame header.") from error

    size = struct.unpack(">I", header)[0]
    if size > max_size:
        raise ValueError("Frame exceeds the maximum allowed size.")

    try:
        return await reader.readexactly(size)
    except asyncio.IncompleteReadError as error:
        raise ConnectionError("Connection closed before the frame was complete.") from error


async def send_json(writer: asyncio.StreamWriter, data: object):
    payload = json.dumps(data).encode("utf-8")
    await send_frame(writer, payload)


async def recv_json(reader: asyncio.StreamReader):
    return json.loads(await recv_frame(reader))
