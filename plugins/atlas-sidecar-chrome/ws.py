# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Small server-side RFC6455 text transport. No third-party runtime dependencies."""
from __future__ import annotations
import base64
import hashlib
import json
import select
import socket
import struct
import threading
import time

MAX_MESSAGE = 16 * 1024 * 1024
MAX_FRAGMENTS = 64        # data frames per message (SC2: tiny fragments must not pile up)
MAX_CONTROL = 64          # control frames (ping/pong) read while waiting for one message
GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'


class WebSocketError(Exception):
    def __init__(self, code=1002, message='Invalid WebSocket frame'):
        self.code = code
        super().__init__(message)


class Closed(WebSocketError):
    pass


def accept_key(key):
    try:
        if len(base64.b64decode(key, validate=True)) != 16:
            raise ValueError()
        return base64.b64encode(hashlib.sha1((key + GUID).encode('ascii')).digest()).decode('ascii')
    except (ValueError, UnicodeError, TypeError):
        raise WebSocketError() from None


def frame(payload, opcode=1, final=True):
    length = len(payload)
    head = bytes([(0x80 if final else 0) | opcode])
    if length < 126:
        head += bytes([length])
    elif length < 65536:
        head += b'\x7e' + struct.pack('!H', length)
    else:
        head += b'\x7f' + struct.pack('!Q', length)
    return head + payload


def unmask(raw, mask):
    """XOR ``raw`` with the 4-byte ``mask`` using big-int arithmetic (fast for multi-MiB frames)."""
    if not raw:
        return b''
    size = len(raw)
    key = (mask * (size // 4 + 1))[:size]
    return (int.from_bytes(raw, 'big') ^ int.from_bytes(key, 'big')).to_bytes(size, 'big')


class WebSocket:
    def __init__(self, sock, max_message=MAX_MESSAGE, max_fragments=MAX_FRAGMENTS):
        self.sock = sock
        self.max_message = max_message
        self.max_fragments = max_fragments
        # Bytes the peer may still send in all (frame headers included), or None for no budget.
        # The broker sets a small budget until the peer has authenticated (pre-auth, A7).
        self.budget = None
        self._send_lock = threading.Lock()
        self._closed = False

    def _exact(self, count, deadline):
        if self.budget is not None:
            if count > self.budget:
                raise WebSocketError(1009, 'WebSocket pre-authentication budget exceeded')
            self.budget -= count
        data = bytearray()
        while len(data) < count:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout()
            # select avoids changing the socket-wide read timeout during concurrent writes.
            if not select.select([self.sock], [], [], left)[0]:
                raise socket.timeout()
            part = self.sock.recv(count - len(data))
            if not part:
                raise Closed(1006, 'WebSocket disconnected')
            data.extend(part)
        return bytes(data)

    def _frame(self, deadline, remaining):
        a, b = self._exact(2, deadline)
        final, opcode, masked, size = bool(a & 128), a & 15, bool(b & 128), b & 127
        if a & 112 or not masked or opcode not in (0, 1, 8, 9, 10):
            raise WebSocketError()
        if size == 126:
            size = struct.unpack('!H', self._exact(2, deadline))[0]
            if size < 126:
                raise WebSocketError()
        elif size == 127:
            size = struct.unpack('!Q', self._exact(8, deadline))[0]
            if size < 65536 or size & (1 << 63):
                raise WebSocketError()
        if opcode >= 8 and (not final or size > 125):
            raise WebSocketError()
        if opcode < 8 and size > remaining:
            raise WebSocketError(1009, 'WebSocket message is too large')
        if self.budget is not None and size + 4 > self.budget:
            raise WebSocketError(1009, 'WebSocket pre-authentication budget exceeded')
        mask = self._exact(4, deadline)
        return final, opcode, unmask(self._exact(size, deadline), mask)

    def receive(self, timeout=60):
        deadline = time.monotonic() + timeout
        chunks, length, fragmented, controls = [], 0, False, 0
        while True:
            final, opcode, payload = self._frame(deadline, self.max_message - length)
            if opcode == 8:
                if len(payload) == 1:
                    raise WebSocketError()
                code = struct.unpack('!H', payload[:2])[0] if payload else 1000
                if payload and not (code in (1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014) or 3000 <= code < 5000):
                    raise WebSocketError()
                try:
                    payload[2:].decode('utf-8')
                except UnicodeDecodeError:
                    raise WebSocketError(1007) from None
                self._send(payload, 8)
                self._closed = True  # the close handshake is complete: send nothing more
                raise Closed(code, 'WebSocket closed')
            if opcode in (9, 10):
                controls += 1
                if controls > MAX_CONTROL:
                    raise WebSocketError(1008, 'Too many WebSocket control frames')
                if opcode == 9:
                    self._send(payload, 10)
                continue
            if (opcode == 0 and not fragmented) or (opcode == 1 and fragmented):
                raise WebSocketError()
            if len(chunks) >= self.max_fragments:
                raise WebSocketError(1009, 'Too many WebSocket fragments')
            chunks.append(payload)
            length += len(payload)
            if final:
                try:
                    return b''.join(chunks).decode('utf-8')
                except UnicodeDecodeError:
                    raise WebSocketError(1007) from None
            fragmented = True

    def _send(self, payload, opcode):
        with self._send_lock:
            if self._closed:
                raise Closed()
            self.sock.sendall(frame(payload, opcode))

    def send_json(self, value):
        self._send(json.dumps(value, separators=(',', ':'), allow_nan=False).encode('utf-8'), 1)

    def close(self, code=1000):
        try:
            self._send(struct.pack('!H', code), 8)
        except (OSError, WebSocketError):
            pass
        finally:
            self._closed = True
            try:
                # Lingering close: drain (bounded) what the peer already sent, so unread bytes do not
                # turn the close into a TCP reset that discards the queued close frame (Windows).
                self.sock.shutdown(socket.SHUT_WR)
                self.sock.settimeout(0.2)
                deadline, drained = time.monotonic() + 0.5, 0
                while drained < 65536 and time.monotonic() < deadline:
                    chunk = self.sock.recv(4096)
                    if not chunk:
                        break
                    drained += len(chunk)
            except OSError:
                pass
            self.sock.close()
