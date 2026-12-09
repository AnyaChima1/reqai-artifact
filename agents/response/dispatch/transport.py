"""Minimal length-prefixed JSON-over-Unix-domain-socket transport, shared
by the signer and dispatch services and their client. Real inter-process
communication (separate `socket.AF_UNIX` connections between separate OS
processes), not an in-process function call standing in for one."""
from __future__ import annotations

import json
import socket
import struct

# Security review fix: the 4-byte length prefix used to be trusted as-is, so a
# peer could announce a ~4 GB message and make the reader allocate for it.
MAX_MESSAGE_BYTES = 1 << 20


def send_json(sock: socket.socket, obj: dict) -> None:
    payload = json.dumps(obj).encode("utf-8")
    if len(payload) > MAX_MESSAGE_BYTES:
        raise ValueError("message exceeds the transport size limit")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_json(sock: socket.socket) -> dict | None:
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    if length > MAX_MESSAGE_BYTES:
        raise ValueError(f"message of {length} bytes exceeds the {MAX_MESSAGE_BYTES}-byte limit")
    payload = _recv_exact(sock, length)
    if payload is None:
        return None
    return json.loads(payload.decode("utf-8"))


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def connect(socket_path: str, timeout_s: float = 2.0) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    sock.connect(socket_path)
    return sock


def request(socket_path: str, obj: dict, timeout_s: float = 2.0) -> dict:
    with connect(socket_path, timeout_s) as sock:
        send_json(sock, obj)
        resp = recv_json(sock)
        if resp is None:
            raise ConnectionError(f"no response from {socket_path}")
        return resp
