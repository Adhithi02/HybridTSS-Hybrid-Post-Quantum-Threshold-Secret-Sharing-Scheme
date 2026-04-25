"""
Core Utility Functions for HybridTSS.

Provides TCP message framing along with type-safe hex encodings and decodings
to preserve 127-bit field elements within JSON serialization.
"""

import json
import socket
from typing import Any


def send_msg(sock: socket.socket, data: dict) -> None:
    """
    Send a JSON message with a 4-byte big-endian length header.

    Uses sock.sendall() — guaranteed delivery of all bytes.

    Layer: N/A (transport utility)

    Parameters:
        sock: socket object to send data over.
        data: JSON-serialisable payload dict.

    Raises:
        OSError on socket failure.
    """
    payload = json.dumps(data).encode("utf-8")
    header  = len(payload).to_bytes(4, byteorder="big")
    sock.sendall(header + payload)


def recv_msg(sock: socket.socket) -> dict:
    """
    Receive a length-prefixed JSON message.

    Reads exactly 4 bytes for length, then exactly that many bytes.

    Layer: N/A (transport utility)

    Parameters:
        sock: incoming socket object.

    Returns:
        dict: The deserialised message payload.

    Raises:
        ConnectionError: If the socket closes mid-message.
        json.JSONDecodeError: If the payload is malformed.
    """
    def _recv_exactly(n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Socket closed mid-message")
            buf += chunk
        return buf

    raw_len  = _recv_exactly(4)
    msg_len  = int.from_bytes(raw_len, byteorder="big")
    raw_data = _recv_exactly(msg_len)
    return json.loads(raw_data.decode("utf-8"))


def int_to_hex(n: int) -> str:
    """
    Convert integer to hex string without 0x prefix.

    Layer: N/A (data encoding)

    Parameters:
        n: Python integer.

    Returns:
        str: hex representation.
    """
    return format(n, "x")


def hex_to_int(h: str) -> int:
    """
    Convert hex string (with or without 0x) to integer.

    Layer: N/A (data encoding)

    Parameters:
        h: hex string.

    Returns:
        int: integer value.
    """
    return int(h, 16)


def bytes_to_hex(b: bytes) -> str:
    """
    Convert bytes to hex string.

    Layer: N/A (data encoding)

    Parameters:
        b: bytes object.

    Returns:
        str: hex representation.
    """
    return b.hex()


def hex_to_bytes(h: str) -> bytes:
    """
    Convert hex string to bytes.

    Layer: N/A (data encoding)

    Parameters:
        h: hex string.

    Returns:
        bytes: decoded bytes.
    """
    return bytes.fromhex(h)
