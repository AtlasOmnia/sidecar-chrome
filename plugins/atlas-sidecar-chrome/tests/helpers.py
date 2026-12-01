# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""All network test peers are stdlib, loopback-only and synthetic."""
import base64
import http.client
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
NAME = 'sidecar_chrome_test_plugin'
if NAME not in sys.modules:
    spec = importlib.util.spec_from_file_location(NAME, ROOT / '__init__.py', submodule_search_locations=[str(ROOT)])
    plugin = importlib.util.module_from_spec(spec)
    sys.modules[NAME] = plugin
    spec.loader.exec_module(plugin)
else:
    plugin = sys.modules[NAME]
from sidecar_chrome_test_plugin import proto3
from sidecar_chrome_test_plugin.broker import SHIPPED_EXTENSION_ID, Broker
from sidecar_chrome_test_plugin.chat_bridge import ChromeChat as RealChromeChat
from sidecar_chrome_test_plugin.hub import Hub
from sidecar_chrome_test_plugin.pairing import PairingStore
from sidecar_chrome_test_plugin.ws import WebSocket, WebSocketError, frame, unmask

EXT = SHIPPED_EXTENSION_ID   # R2 P3: /v1/pair accepts the shipped id (plus extra_extension_ids)
ORIGIN = 'chrome-extension://' + EXT


class ChromeChat(RealChromeChat):
    """ChromeChat whose API listener check (A8) trusts the FakeAPI port: only the A8 tests use the real check."""

    def __init__(self, *args, listener=None, **kwargs):
        super().__init__(*args, listener=listener or (lambda port: (True, None)), **kwargs)


class Cred:
    """What a protocol-3 extension keeps after pairing: the pairing id and K (T only to derive K here)."""

    def __init__(self, token, pairing_id, profile=None, label=None, proof=None):
        self.token, self.pairing_id, self.profile, self.label, self.proof = token, pairing_id, profile, label, proof
        self.k = proto3.derive_k(token)


PORT = 8670   # the port bound into store-level pairing tests (no listener)


def pair_body(code, extension_id=EXT, nc=None, *, port, **extra):
    """The protocol-3.3 /v1/pair body for ``code`` sent to ``port`` (R4 K2: the MAC binds the port, the label
    and the Chrome profile sent in ``extra``, an absent one as ""; R2 P1/P2: no codeId, MAC keyed by the
    PBKDF2-stretched code)."""
    nc = nc or proto3.new_nonce()
    code = proto3.normalize_code(code) or code
    label, chrome = extra.get('label'), extra.get('chromeProfile')
    mac = proto3.pair_mac(proto3.pair_key(code, extension_id, nc), extension_id, nc, port,
                          label if isinstance(label, str) else '', chrome if isinstance(chrome, str) else '')
    return {'extensionId': extension_id, 'nc': nc, 'mac': mac, **extra}


def pair32_body(code, extension_id=EXT, nc=None, *, port, **extra):
    """A protocol-3.2 body (port, but no label/chromeProfile in the MAC): an outdated extension's request."""
    nc = nc or proto3.new_nonce()
    code = proto3.normalize_code(code) or code
    return {'extensionId': extension_id, 'nc': nc,
            'mac': proto3.pair32_mac(proto3.pair_key(code, extension_id, nc), extension_id, nc, port), **extra}


def pair31_body(code, extension_id=EXT, nc=None, **extra):
    """A protocol-3.1 body (no port in the MAC): an outdated extension's request."""
    nc = nc or proto3.new_nonce()
    code = proto3.normalize_code(code) or code
    return {'extensionId': extension_id, 'nc': nc,
            'mac': proto3.pair31_mac(proto3.pair_key(code, extension_id, nc), extension_id, nc), **extra}


def pair_proof(code, extension_id, nc, ns, port, pairing_id, profile, label):
    """The proof a protocol-3.3 extension expects from the broker (binds the answered profile and label)."""
    code = proto3.normalize_code(code) or code
    return proto3.pair_proof(proto3.pair_key(code, extension_id, nc), nc, ns, port, pairing_id, profile, label)


PAIR_RESPONSE_KEYS = {'pairing', 'profile', 'label', 'ns', 'proof'}


def pair_cred(code, body, value, port, extension_id=EXT):
    """What a protocol-3.3 extension does with a 200 answer: refuse a token or a bad proof (over nc, ns,
    port, pairing id and the answer's own profile and label), then derive T and K itself. ``value`` is the
    parsed answer (or the store's result dict)."""
    if set(value) != PAIR_RESPONSE_KEYS:
        raise AssertionError('unexpected pairing answer keys: %r' % sorted(value))
    code = proto3.normalize_code(code) or code
    pk = proto3.pair_key(code, extension_id, body['nc'])
    if not proto3.equal(value['proof'], proto3.pair_proof(pk, body['nc'], value['ns'], port, value['pairing'],
                                                          value['profile'], value['label'])):
        raise AssertionError('pairing proof did not verify')
    token = proto3.pair_token(pk, body['nc'], value['ns'], port, value['pairing'])
    return Cred(token, value['pairing'], value['profile'], value['label'], value['proof'])


def without_seen(store):
    """pairing.json with each pending code's seen-nc list removed: 'nothing changed' for requests that, under
    R4 K2, only record their nc against the live codes."""
    value = json.loads(store.path.read_text(encoding="utf-8"))
    for pending in (value.get('pending') or {}).values():
        pending.pop('seen', None)
    return value


def sign(cred, method, path, raw, port, ts=None, nonce=None):
    split = path.split('?', 1)
    ts = int(time.time() * 1000) if ts is None else ts
    nonce = nonce or proto3.new_nonce()
    mac = proto3.request_mac(cred.k, method, split[0], split[1] if len(split) > 1 else '', ts, nonce, raw or b'', port)
    return proto3.authorization_header(cred.pairing_id, ts, nonce, mac), nonce


LAST = {}   # the nonce of the last signed request (tests check response proofs with it)


def request(port, path, body=None, token=None, origin=ORIGIN, host=None, method=None, extra=None, ts=None, nonce=None,
            plain=False):
    """``/v1/chat`` bodies are sent encrypted (R2 T2) unless ``plain``."""
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    headers = {'Content-Type': 'application/json'}
    if origin is not None:
        headers['Origin'] = origin
    method = method or ('POST' if body is not None else 'GET')
    raw = json.dumps(body).encode() if body is not None else None
    if raw is not None and path == '/v1/chat' and isinstance(token, Cred) and not plain:
        ts = int(time.time() * 1000) if ts is None else ts
        nonce = nonce or proto3.new_nonce()
        raw = proto3.chat_encrypt(token.k, ts, nonce, raw, os.urandom(12))
    if isinstance(token, Cred):
        headers['Authorization'], LAST['n'] = sign(token, method, path, raw, port, ts, nonce)
    elif token is not None:
        headers['Authorization'] = 'Bearer ' + token
    if host:
        headers['Host'] = host
    headers.update(extra or {})
    conn.request(method, path, raw, headers)
    reply = conn.getresponse()
    data = reply.read()
    result = reply.status, dict(reply.getheaders()), data
    conn.close()
    return result


def proof_ok(cred, status, headers, raw, n=None):
    return proto3.equal(headers.get('X-Sidecar-Proof'), proto3.response_proof(cred.k, n or LAST['n'], status, raw))


def masked(payload, opcode=1, final=True):
    raw = frame(payload, opcode, final)
    size = len(payload)
    offset = 2 if size < 126 else 4 if size < 65536 else 10
    mask = b'\x01\x02\x03\x04'
    return raw[:1] + bytes([raw[1] | 128]) + raw[2:offset] + mask + unmask(payload, mask)


class Client:
    """Fake extension socket. With a Cred it runs the protocol-3 handshake and checks the broker's proof."""

    def __init__(self, port, token, extension_id=EXT, authenticate=True, label=None, chrome_profile=''):
        self.port = port
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=3)
        self.stream = self.sock.makefile('rb')
        key = base64.b64encode(os.urandom(16)).decode()
        head = (f'GET /v1/extension/socket HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
                f'Origin: chrome-extension://{extension_id}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                f'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n')
        self.sock.sendall(head.encode())
        self.status = self.stream.readline()
        while self.stream.readline() != b'\r\n':
            pass
        if b'101' not in self.status:
            raise AssertionError(self.status)
        self.ready = None
        self.challenge = None
        if authenticate:
            self.handshake(token)

    def handshake(self, cred, nc=None, proof=None):
        nc = nc or proto3.new_nonce()
        self.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': nc})
        self.challenge = self.receive()
        if self.challenge.get('type') != 'challenge':
            self.ready = self.challenge
            return self.ready
        if not proto3.equal(self.challenge.get('proof'),
                            proto3.ws_server_proof(cred.k, nc, self.challenge['ns'], self.port)):
            raise AssertionError('broker proof did not verify')
        self.send({'type': 'auth', 'proof': proof or proto3.ws_client_proof(cred.k, nc, self.challenge['ns'], self.port)})
        self.ready = self.receive()
        return self.ready

    def send(self, value):
        self.sock.sendall(masked(json.dumps(value).encode()))

    def receive_frame(self):
        head = self.stream.read(2)
        if len(head) != 2:
            raise EOFError()
        a, b = head
        size = b & 127
        if size == 126:
            size = struct.unpack('!H', self.stream.read(2))[0]
        elif size == 127:
            size = struct.unpack('!Q', self.stream.read(8))[0]
        if b & 128:
            raise AssertionError('Server frames must not be masked')
        return a & 15, self.stream.read(size)

    def receive(self):
        opcode, payload = self.receive_frame()
        if opcode == 8:
            return {'close': struct.unpack('!H', payload)[0]}
        return json.loads(payload)

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.stream.close()
        self.sock.close()


class FakeAPI:
    def __init__(self, mode='complete'):
        self.mode = mode
        self.calls = []
        self.started = threading.Event()
        self.stopped = threading.Event()
        self.events_open = threading.Event()
        self.status = 'running'
        self.count = 0
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def log_message(self, *args):
                pass
            def do_POST(self):
                size = int(self.headers.get('Content-Length', 0))
                body = json.loads(self.rfile.read(size))
                owner.calls.append((self.command, self.path, dict(self.headers), body))
                if self.path.endswith('/stop'):
                    owner.status = 'cancelled'
                    owner.stopped.set()
                    self.reply(200, {'run_id': 'test-run', 'status': 'cancelled'})
                else:
                    owner.count += 1
                    owner.started.set()
                    if owner.mode == 'reject':
                        self.reply(401, {'error': 'never forwarded'})
                    elif owner.mode == 'lost_ack' and owner.count == 1:
                        self.connection.shutdown(socket.SHUT_RDWR)
                    else:
                        self.reply(202, {'run_id': 'test-run', 'status': 'running'})
            def do_GET(self):
                owner.calls.append((self.command, self.path, dict(self.headers), None))
                if self.path.endswith('/events'):
                    if owner.mode == 'no_events':
                        self.reply(404, {})
                        return
                    self.send_response(200)
                    self.send_header('Content-Type', 'text/event-stream')
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.close_connection = True
                    owner.events_open.set()
                    if owner.mode in ('hold', 'timeout'):
                        owner.stopped.wait(3)
                        return
                    events = [
                        {'event': 'tool.started', 'tool': 'chrome_tabs_list', 'seq': 0},
                        {'event': 'tool.completed', 'tool': 'chrome_tabs_list', 'seq': 1},
                        {'event': 'message.delta', 'delta': 'Hel', 'seq': 2},
                        {'event': 'message.delta', 'delta': 'lo', 'seq': 3},
                        {'event': 'run.completed', 'output': 'Hello', 'seq': 4},
                    ]
                    if owner.mode == 'malformed_events':
                        self.wfile.write(b'data: invalid json\n\n')
                    else:
                        for value in events:
                            self.wfile.write(('data: ' + json.dumps(value) + '\n\n').encode())
                            self.wfile.flush()
                    owner.status = 'completed'
                else:
                    if owner.mode not in ('hold', 'timeout'):
                        owner.status = 'completed'
                    self.reply(200, {'run_id': 'test-run', 'status': owner.status, 'output': 'Hello'})
            def reply(self, status, value):
                raw = json.dumps(value).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(raw)
                self.close_connection = True
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.stopped.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
