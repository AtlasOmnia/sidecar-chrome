# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Security round 1 regressions (docs/SECURITY-DECISIONS-R1.md A1-A9, B3, B12, SC2 ws).

Each test asserts the refusal AND that nothing happened (no frame, no command, no write, no
connection, no key on the wire). All peers are loopback, synthetic and stdlib.
"""
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from .helpers import (EXT, ORIGIN, ChromeChat, Client, Cred, FakeAPI, Hub, LAST, PairingStore, WebSocket,
                      WebSocketError, masked, pair_body, pair_cred, plugin, proof_ok, request, sign)
from .test_integration import BrokerBase, sse_events
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import chat_bridge as chat_module
from sidecar_chrome_test_plugin import pairing as pairing_module
from sidecar_chrome_test_plugin import proto3

VECTORS = Path(plugin.__file__).resolve().parents[2] / 'docs' / 'protocol3-vectors.json'


def hm(key, msg):
    import hmac
    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()


class Protocol3Vectors(unittest.TestCase):
    """docs/protocol3-vectors.json is what the extension tests against: recompute every value two ways."""

    def setUp(self):
        self.v = json.loads(VECTORS.read_text(encoding='utf-8'))

    def test_vectors_match_module_and_raw_hmac(self):
        v = self.v
        k = proto3.derive_k(v['token'])
        self.assertEqual(k.hex(), v['k']['k_hex'])
        self.assertEqual(hm(v['token'].encode(), 'sidecar-chrome/k1'), v['k']['k_hex'])
        nc, ns, n, port = v['nonces']['nc'], v['nonces']['ns'], v['nonces']['n'], v['port']
        self.assertEqual(nc, proto3.b64url(bytes(range(32))))
        self.assertEqual(v['pairingId'], proto3.b64url(bytes(range(16))))
        self.assertEqual(v['ws']['server_proof'], proto3.ws_server_proof(k, nc, ns, port))
        self.assertEqual(v['ws']['server_proof'], hm(k, v['ws']['server_msg']))
        self.assertEqual(v['ws']['client_proof'], proto3.ws_client_proof(k, nc, ns, port))
        self.assertEqual(v['ws']['client_proof'], hm(k, v['ws']['client_msg']))
        self.assertNotEqual(v['ws']['server_proof_other_port_9999'], v['ws']['server_proof'])
        for case in v['http']:
            body = case['body_utf8'].encode()
            self.assertEqual(case['body_sha256'], hashlib.sha256(body).hexdigest())
            self.assertEqual(case['mac'], proto3.request_mac(k, case['method'], case['path'], case['query'], case['ts'],
                                                             case['n'], body, port))
            self.assertEqual(case['mac'], hm(k, case['msg']))
            self.assertEqual(proto3.parse_authorization(case['authorization']),
                             (v['pairingId'], int(case['ts']), case['n'], case['mac']))
        for case in v['response']:
            self.assertEqual(case['proof'], proto3.response_proof(k, case['n'], case['status'], case['body_utf8'].encode()))
            self.assertEqual(case['proof'], hm(k, case['msg']))
        self.assertEqual(v['sse']['proof'], proto3.sse_proof(k, n))
        self.assertEqual(v['sse']['proof'], hm(k, v['sse']['msg']))
        pair = v['pair']
        self.assertEqual(pair['mac'], proto3.legacy_pair_mac(pair['code'], pair['extensionId'], pair['nc']))   # legacy (R2: pair31)
        self.assertEqual(pair['mac'], hm(pair['code'].encode(), pair['mac_msg']))
        self.assertEqual(pair['proof'], proto3.legacy_pair_proof(pair['code'], pair['nc'], pair['token']))
        self.assertEqual(pair['proof'], hm(pair['code'].encode(), pair['proof_msg']))
        command, key = v['command'], v['command']['key_utf8'].encode()
        self.assertEqual(command['challenge_proof'], proto3.cmd_challenge_proof(key, nc, ns, port))
        self.assertEqual(command['request_mac'], proto3.cmd_request_mac(key, nc, ns, port, command['body_utf8'].encode()))
        self.assertEqual(command['response_proof'],
                         proto3.cmd_response_proof(key, nc, 200, command['response_body_utf8'].encode()))

    def test_encodings(self):
        self.assertTrue(proto3.valid_nonce(proto3.new_nonce()))
        self.assertTrue(proto3.valid_pairing_id(proto3.new_pairing_id()))
        self.assertEqual(proto3.normalize_code('abcd efgh-jk23'), 'ABCD-EFGH-JK23')   # R2 P1: 12 symbols
        self.assertIsNone(proto3.normalize_code('ABCDE-FGH23'))   # round-1 length
        self.assertIsNone(proto3.normalize_code('ABCD-EFGH'))     # protocol-2 length
        self.assertIsNone(proto3.parse_authorization('Sidecar id=%s, ts=0123, n=%s, mac=%s' % ('A' * 22, 'n' * 43, '0' * 64)))
        self.assertFalse(proto3.equal(None, 'x'))


# --- A2: WebSocket handshake ---------------------------------------------------------------------

class Handshake(BrokerBase):
    def raw(self):
        client = Client(self.port, None, authenticate=False)
        self.addCleanup(client.close)
        return client

    def test_broker_proves_itself_first_bound_to_nonce_and_port(self):
        cred = self.pair()
        client = self.raw()
        nc = proto3.new_nonce()
        client.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': nc})
        challenge = client.receive()
        self.assertEqual(set(challenge), {'type', 'ns', 'proof'})
        self.assertEqual(challenge['proof'], proto3.ws_server_proof(cred.k, nc, challenge['ns'], self.port))
        self.assertNotEqual(challenge['proof'], proto3.ws_server_proof(cred.k, nc, challenge['ns'], self.port + 1))
        self.assertNotIn(cred.token, json.dumps(challenge))
        client.send({'type': 'auth', 'proof': proto3.ws_client_proof(cred.k, nc, challenge['ns'], self.port)})
        self.assertEqual(client.receive()['type'], 'ready')

    def test_wrong_client_proof_closes_without_session(self):
        cred = self.pair()
        client = self.raw()
        client.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': proto3.new_nonce()})
        client.receive()
        client.send({'type': 'auth', 'proof': '0' * 64})
        self.assertEqual(client.receive(), {'close': 4401})
        self.assertEqual(self.broker._sessions, {})
        self.assertEqual(self.broker.command('chrome.tabs.list', {}, profile='test')['error']['code'], 'not_connected')

    def test_replayed_handshake_fails(self):
        cred = self.pair()
        first = self.raw()
        nc = proto3.new_nonce()
        first.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': nc})
        ns = first.receive()['ns']
        proof = proto3.ws_client_proof(cred.k, nc, ns, self.port)
        first.send({'type': 'auth', 'proof': proof})
        self.assertEqual(first.receive()['type'], 'ready')
        # A recorded hello + auth replayed on a new socket meets a fresh server nonce.
        second = self.raw()
        second.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': nc})
        self.assertNotEqual(second.receive()['ns'], ns)
        second.send({'type': 'auth', 'proof': proof})
        self.assertEqual(second.receive(), {'close': 4401})
        self.assertTrue(self.broker.connected('Chrome'))   # the genuine socket was not replaced

    def test_protocol_two_auth_is_refused_before_any_lookup(self):
        cred = self.pair()
        with mock.patch.object(self.store, 'get', side_effect=AssertionError('looked up')) as get:
            for frame in ({'type': 'auth', 'token': cred.token}, {'type': 'hello', 'protocol': 2, 'pairing': cred.pairing_id,
                                                                   'nc': proto3.new_nonce()}):
                client = self.raw()
                client.send(frame)
                self.assertEqual(client.receive(), {'close': 4426})
            self.assertEqual(get.call_count, 0)
        self.assertEqual(self.broker._sessions, {})

    def test_unknown_pairing_or_other_extension_gets_no_challenge(self):
        cred = self.pair()
        for pairing in ('A' * 22, cred.pairing_id + 'x'):
            client = self.raw()
            client.send({'type': 'hello', 'protocol': 3, 'pairing': pairing, 'nc': proto3.new_nonce()})
            self.assertEqual(client.receive(), {'close': 4401})
        client = self.raw()
        client.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': proto3.new_nonce(), 'token': 'x'})
        self.assertEqual(client.receive(), {'close': 4401})

    def test_no_command_reaches_an_unauthenticated_socket(self):
        cred = self.pair()
        client = self.raw()
        client.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': proto3.new_nonce()})
        client.receive()   # challenge; no auth sent
        self.assertEqual(self.broker.command('chrome.tabs.list', {}, profile='test')['error']['code'], 'not_connected')
        client.sock.settimeout(0.3)
        with self.assertRaises((socket.timeout, OSError)):
            client.receive_frame()   # nothing else was sent to it


# --- A3: panel requests ----------------------------------------------------------------------------

class PanelRequests(BrokerBase):
    def stop_spy(self):
        calls = []
        chat = self.hub.chat('test')
        original = chat.stop_conversation
        chat.stop_conversation = lambda c: calls.append(c) or original(c)
        return calls

    def test_signed_status_and_proof_on_success_and_error(self):
        cred = self.pair()
        status, headers, raw = request(self.port, '/v1/status', token=cred)
        self.assertEqual(status, 200)
        self.assertTrue(proof_ok(cred, status, headers, raw))
        self.assertEqual(headers['Access-Control-Expose-Headers'], 'X-Sidecar-Proof')
        status, headers, raw = request(self.port, '/v1/chat/history?conversationId=x', token=cred)
        self.assertEqual(status, 404)
        self.assertTrue(proof_ok(cred, status, headers, raw))   # authenticated errors are signed too
        status, headers, raw = request(self.port, '/v1/status', token=Cred('other', cred.pairing_id))
        self.assertEqual(status, 401)
        self.assertNotIn('X-Sidecar-Proof', headers)            # never sign for an unauthenticated caller

    def test_revoked_pairing_gets_a_signed_pair_again_answer_and_nothing_else(self):
        cred = self.pair()
        self.store.unpair(cred.label)
        for method, path, body in (('GET', '/v1/status', None), ('POST', '/v1/chat', {'message': 'hi'})):
            with self.subTest(path=path):
                status, headers, raw = request(self.port, path, body, token=cred)
                # Signed with the revoked K: the panel says "pair again", not "this isn't your broker".
                self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'revoked'}}))
                self.assertTrue(proof_ok(cred, status, headers, raw))
        self.assertEqual(self.api.calls, [])                       # nothing reached chat
        self.assertIsNone(self.store.get(cred.pairing_id))         # a revoked K authenticates nothing
        status, headers, raw = request(self.port, '/v1/status', token=Cred('wrong-token', cred.pairing_id))
        self.assertEqual(status, 401)
        self.assertNotIn('X-Sidecar-Proof', headers)               # a wrong MAC is never signed
        # Re-pairing the same label revokes the replaced pairing the same way; the window is 30 days.
        fresh = self.pair()
        replaced = self.pair()
        status, headers, raw = request(self.port, '/v1/status', token=fresh)
        self.assertEqual((status, json.loads(raw)['error']['code']), (401, 'revoked'))
        self.assertEqual(request(self.port, '/v1/status', token=replaced)[0], 200)
        self.store.clock = lambda: time.time() + pairing_module.REVOKED_SECONDS + 1
        status, headers, raw = request(self.port, '/v1/status', token=fresh, origin=None)
        self.assertEqual(status, 401)
        self.assertNotIn('X-Sidecar-Proof', headers)

    def test_bearer_is_refused_without_lookup(self):
        cred = self.pair()
        with mock.patch.object(self.store, 'get', side_effect=AssertionError('looked up')):
            status, headers, raw = request(self.port, '/v1/status', token=cred.token)
        self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'repair_required'}}))
        self.assertNotIn('X-Sidecar-Proof', headers)

    def test_stale_and_future_timestamps(self):
        cred = self.pair()
        calls = self.stop_spy()
        now = int(time.time() * 1000)
        for ts in (now - 61000, now + 61000):
            status, _, raw = request(self.port, '/v1/chat/stop', {'conversationId': 'chrome-' + 'a' * 32}, token=cred, ts=ts)
            self.assertEqual((status, json.loads(raw)['error']['code']), (401, 'stale_request'))
        self.assertEqual(calls, [])
        self.assertEqual(self.broker._nonces, {})

    def test_replayed_nonce_is_refused_and_does_nothing(self):
        cred = self.pair()
        calls = self.stop_spy()
        body = {'conversationId': 'chrome-' + 'a' * 32}
        ts, nonce = int(time.time() * 1000), proto3.new_nonce()
        self.assertEqual(request(self.port, '/v1/chat/stop', body, token=cred, ts=ts, nonce=nonce)[0], 200)
        status, headers, raw = request(self.port, '/v1/chat/stop', body, token=cred, ts=ts, nonce=nonce)
        self.assertEqual((status, json.loads(raw)['error']['code']), (401, 'replayed'))
        self.assertEqual(len(calls), 1)

    def test_mac_binds_method_path_query_body_and_port(self):
        cred = self.pair()
        calls = self.stop_spy()
        raw = json.dumps({'conversationId': 'chrome-' + 'a' * 32}).encode()
        good, _ = sign(cred, 'POST', '/v1/chat/stop', raw, self.port)
        tampered = [
            ('POST', '/v1/chat/stop', raw.replace(b'a', b'b', 1), good),
            ('POST', '/v1/chat/stop?x=1', raw, sign(cred, 'POST', '/v1/chat/stop', raw, self.port)[0]),
            ('POST', '/v1/chat/stop', raw, sign(cred, 'POST', '/v1/chat/stop', raw, self.port + 1)[0]),
            ('POST', '/v1/chat/stop', raw, sign(cred, 'GET', '/v1/chat/stop', raw, self.port)[0]),
            ('POST', '/v1/chat/stop', raw, sign(cred, 'POST', '/v1/chat', raw, self.port)[0]),
        ]
        for method, path, body, authorization in tampered:
            with self.subTest(path=path, body=body[:20]):
                conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
                conn.request(method, path, body, {'Origin': ORIGIN, 'Authorization': authorization,
                                                  'Content-Type': 'application/json'})
                reply = conn.getresponse()
                self.assertEqual(reply.status, 401)
                self.assertIsNone(reply.getheader('X-Sidecar-Proof'))
                reply.read()
                conn.close()
        self.assertEqual(calls, [])

    def test_replay_cache_is_bounded_and_fails_closed(self):
        cred = self.pair()
        now = int(time.time() * 1000)
        # R3 B4: the bound is per pairing; this pairing's own full partition answers busy (retry), never
        # forgets a live nonce early.
        with self.broker._lock:
            self.broker._nonces[cred.pairing_id] = [now + 999999, {str(i): now + 999999 for i in range(broker_module.NONCE_CACHE)}]
        status, _, raw = request(self.port, '/v1/status', token=cred)
        self.assertEqual((status, json.loads(raw)['error']['code']), (503, 'busy'))
        with self.broker._lock:
            self.broker._nonces[cred.pairing_id] = [now - 1, {str(i): now - 1 for i in range(broker_module.NONCE_CACHE)}]
        self.assertEqual(request(self.port, '/v1/status', token=cred)[0], 200)   # expired entries are pruned
        self.assertLessEqual(len(self.broker._nonces[cred.pairing_id][1]), 1)

    def test_sse_meta_proof_is_bound_to_the_request_nonce(self):
        cred = self.pair()
        status, headers, raw = request(self.port, '/v1/chat', {'message': 'hi'}, token=cred)
        meta = sse_events(raw)[0][1]
        self.assertEqual(meta['proof'], proto3.sse_proof(cred.k, LAST['n']))
        self.assertNotEqual(meta['proof'], proto3.sse_proof(cred.k, proto3.new_nonce()))


# --- A4: pairing endpoint ----------------------------------------------------------------------

class PairEndpoint(BrokerBase):
    def test_plain_code_is_refused_and_counts_nothing(self):
        code = self.store.create_code('test')
        before = self.store.path.read_bytes()
        for body in ({'code': code, 'extensionId': EXT}, dict(pair_body(code, port=self.port), code=code)):
            status, _, raw = request(self.port, '/v1/pair', body)
            self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(request(self.port, '/v1/pair', pair_body(code, port=self.port))[0], 200)

    def test_wrong_guesses_from_other_codes_do_not_void_a_code(self):
        mine = self.store.create_code('test')
        other = self.store.create_code('other')
        for _ in range(6):
            body = pair_body(other[:10] + ('ZZ' if other[10:] != 'ZZ' else 'YY'), port=self.port)
            self.assertEqual(request(self.port, '/v1/pair', body)[0], 401)
        self.assertEqual(request(self.port, '/v1/pair', pair_body(mine, port=self.port))[0], 200)

    def test_large_pre_auth_body_refused(self):
        code = self.store.create_code('test')
        status, _, raw = request(self.port, '/v1/pair', dict(pair_body(code, port=self.port), label='x' * 5000))
        self.assertEqual(status, 413)
        self.assertEqual(request(self.port, '/v1/pair', pair_body(code, port=self.port))[0], 200)


# --- A5: command endpoint ------------------------------------------------------------------------

def command_exchange(port, kid, key, body, nc=None, post_on_new_connection=False, extra_post=False, origin=None):
    """One raw A5 exchange; returns (challenge status, post status, post headers, post raw)."""
    nc = nc or proto3.new_nonce()
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    conn.request('GET', '/v1/command/challenge?kid=%s&nc=%s' % (kid, nc))
    reply = conn.getresponse()
    value = json.loads(reply.read())
    if reply.status != 200:
        return reply.status, None, None, None
    ns = value['ns']
    assert proto3.equal(value['proof'], proto3.cmd_challenge_proof(key.encode(), nc, ns, port))
    raw = json.dumps(body).encode()
    headers = {'Authorization': proto3.command_authorization(kid, nc, ns, proto3.cmd_request_mac(key.encode(), nc, ns, port, raw)),
               'Content-Type': 'application/json'}
    if origin:
        headers['Origin'] = origin
    if post_on_new_connection:
        conn.close()
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    results = []
    for _ in range(2 if extra_post else 1):
        try:
            conn.request('POST', '/v1/command', raw, headers)
            reply = conn.getresponse()
            results.append((reply.status, dict(reply.getheaders()), reply.read()))
        except (OSError, http.client.HTTPException):
            results.append((None, {}, b''))
            conn.close()
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    conn.close()
    status, headers_out, data = results[-1]
    return 200, status, headers_out, data


class CommandEndpoint(BrokerBase):
    def setUp(self):
        super().setUp()
        self.cred = self.pair()
        self.client, self.responder = self.connect(self.cred)
        self.key = self.broker.command_key('test')
        self.body = {'tool': 'chrome.tabs.list', 'args': {}, 'caller': 'cli', 'session': 's-' + 'c' * 32}

    def test_signed_round_trip_with_response_proof(self):
        nc = proto3.new_nonce()
        _, status, headers, raw = command_exchange(self.port, 'test', self.key, self.body, nc=nc)
        self.assertEqual(status, 200)
        self.assertEqual(headers['X-Sidecar-Proof'], proto3.cmd_response_proof(self.key.encode(), nc, 200, raw))
        self.assertEqual(self.responder.commands[-1]['profile'], 'test')

    def test_profile_comes_from_the_key_never_the_body(self):
        _, status, headers, raw = command_exchange(self.port, 'test', self.key, dict(self.body, profile='moderation'))
        self.assertEqual((status, json.loads(raw)['error']['code']), (400, 'invalid_args'))
        self.assertEqual(self.responder.commands, [])
        # A key for another profile does not exist here: a dummy challenge (R2 T3) that verifies under no
        # key we hold, and a command on it is refused; nothing dispatched.
        nc = proto3.new_nonce()
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request('GET', '/v1/command/challenge?kid=moderation&nc=' + nc)
        reply = conn.getresponse()
        value = json.loads(reply.read())
        self.assertEqual(reply.status, 200)
        self.assertFalse(proto3.equal(value['proof'], proto3.cmd_challenge_proof(self.key.encode(), nc, value['ns'], self.port)))
        raw = json.dumps(self.body).encode()
        mac = proto3.cmd_request_mac(self.key.encode(), nc, value['ns'], self.port, raw)
        conn.request('POST', '/v1/command', raw, {'Authorization': proto3.command_authorization('moderation', nc, value['ns'], mac),
                                                  'Content-Type': 'application/json'})
        self.assertEqual(conn.getresponse().status, 401)
        self.assertEqual(self.responder.commands, [])

    def test_challenge_is_bound_to_its_connection_and_single_use(self):
        _, status, _, _ = command_exchange(self.port, 'test', self.key, self.body, post_on_new_connection=True)
        self.assertEqual(status, 401)
        _, status, _, _ = command_exchange(self.port, 'test', self.key, self.body, extra_post=True)
        self.assertIn(status, (401, None))   # the second POST on one challenge never runs
        self.assertEqual(len(self.responder.commands), 1)

    def test_origin_and_bearer_refused(self):
        _, status, _, _ = command_exchange(self.port, 'test', self.key, self.body, origin=ORIGIN)
        self.assertEqual(status, 403)
        status, _, _ = request(self.port, '/v1/command', self.body, token=self.key, origin=None)
        self.assertEqual(status, 401)
        self.assertEqual(self.responder.commands, [])

    def test_challenge_refusals(self):
        nonce = proto3.new_nonce()
        for path, origin, method, code in [
                ('/v1/command/challenge?kid=test&nc=' + nonce, ORIGIN, None, 403),
                ('/v1/command/challenge?kid=test&nc=' + nonce, None, 'POST', 404),
                ('/v1/command/challenge?nc=' + nonce, None, None, 400),
                ('/v1/command/challenge?kid=test&nc=short', None, None, 400),
                ('/v1/command/challenge?kid=test&nc=%s&nc=%s' % (nonce, nonce), None, None, 400),
                ('/v1/command/challenge?kid=test&nc=%s&x=1' % nonce, None, None, 400),
                ('/v1/command/challenge?kid=nobody&nc=' + nonce, None, None, 200),   # R2 T3: dummy proof
                ('/v1/command/challenge?nonce=' + nonce, None, None, 400)]:
            with self.subTest(path=path, method=method):
                status, headers, raw = request(self.port, path, origin=origin, method=method,
                                               extra={'Content-Length': '0'} if method == 'POST' else None)
                self.assertEqual(status, code)
                self.assertNotIn(self.key, raw.decode())

    def test_root_command_key_is_removed_on_start(self):
        legacy = self.store.directory / 'command.key'
        self.assertFalse(legacy.exists())
        hub = Hub(Path(self.tmp.name) / 'second', 0)
        pairing_module.write_private(hub.store.directory / 'command.key', 'stale', hub.store.root)
        attachment = hub.attach('x')
        self.addCleanup(hub.detach, attachment)
        self.assertFalse((hub.store.directory / 'command.key').exists())


class Impostor:
    """Something else on the broker port. ``relay_to`` forwards challenges to a real broker."""

    def __init__(self, relay_to=None, proof=None, key=None):
        self.seen = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def _reply(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length) if length else b''
                outer.seen.append((self.command, self.path, self.headers.get('Authorization'), body))
                if self.command == 'GET' and relay_to:
                    conn = http.client.HTTPConnection('127.0.0.1', relay_to, timeout=5)
                    conn.request('GET', self.path)
                    data = conn.getresponse().read()
                    conn.close()
                elif self.command == 'GET' and key:
                    # Knows the key (it is the real broker's shape) but is replaced before the POST.
                    query = dict(p.split('=', 1) for p in self.path.split('?', 1)[1].split('&'))
                    ns = proto3.new_nonce()
                    data = json.dumps({'ns': ns, 'proof': proto3.cmd_challenge_proof(
                        key.encode(), query['nc'], ns, outer.port)}).encode()
                elif self.command == 'GET':
                    data = json.dumps({'ns': proto3.new_nonce(), 'proof': proof or '0' * 64}).encode()
                else:
                    data = json.dumps({'ok': True, 'data': {'forged': True}}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _reply

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ImpostorNeverGetsAnything(BrokerBase):
    def setUp(self):
        super().setUp()
        self.cred = self.pair()
        self.client, self.responder = self.connect(self.cred)
        self.key = self.broker.command_key('test')

    def remote_via(self, impostor):
        self.addCleanup(impostor.close)
        # The key file names the impostor's port (as after a crash and rebind): only the proof protects.
        pairing_module.write_private(self.key_dir / 'command-test.key',
                                     json.dumps({'key': self.key, 'port': impostor.port, 'profile': 'test'}), self.store.root)
        return plugin._remote(self.key_dir, self.store.root, 'test', 'chrome.tabs.list', {'secret': 1} and {}, 'cli',
                              session='s-' + 'd' * 32)

    def assert_nothing_leaked(self, impostor):
        for method, path, authorization, body in impostor.seen:
            self.assertNotIn(self.key, (path or '') + (authorization or '') + body.decode())

    def test_wrong_proof(self):
        impostor = Impostor(proof='0' * 64)
        self.assertEqual(self.remote_via(impostor)['error']['code'], 'not_running')
        self.assertEqual([s[0] for s in impostor.seen], ['GET'])   # the command was never sent
        self.assert_nothing_leaked(impostor)

    def test_relay_to_the_real_broker_fails_because_the_port_is_in_the_mac(self):
        impostor = Impostor(relay_to=self.port)
        self.assertEqual(self.remote_via(impostor)['error']['code'], 'not_running')
        self.assertEqual([s[0] for s in impostor.seen], ['GET'])
        self.assertEqual(self.responder.commands, [])

    def test_replaced_listener_result_without_proof_is_refused(self):
        impostor = Impostor(key=self.key)   # passes the challenge, then answers the POST itself
        result = self.remote_via(impostor)
        self.assertEqual(result['error']['code'], 'not_running')   # the forged {"forged": true} is not accepted
        self.assert_nothing_leaked(impostor)

    def test_non_private_key_file_is_not_used(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(0.3)
            path = self.key_dir / 'command-test.key'
            pairing_module.write_private(path, json.dumps({'key': self.key, 'port': listener.getsockname()[1],
                                                           'profile': 'test'}), self.store.root)
            if os.name == 'nt':   # chmod cannot widen a Windows ACL: grant Everyone read instead
                import subprocess
                subprocess.run(['icacls', str(path), '/grant', '*S-1-1-0:(R)'], check=True, capture_output=True)
            else:
                os.chmod(path, 0o644)
            result = plugin._remote(self.key_dir, self.store.root, 'test', 'chrome.tabs.list', {}, 'cli')
            self.assertEqual(result['error']['code'], 'not_running')
            with self.assertRaises(socket.timeout):
                listener.accept()   # zero connections


# --- A7: pre-auth limits ---------------------------------------------------------------------------

class PreAuthLimits(BrokerBase):
    def test_at_most_four_unauthenticated_sockets_and_panel_still_works(self):
        cred = self.pair()
        held = []
        # 4 general pre-auth slots plus the reserved one (R2 T3; tested in test_security_r2).
        for _ in range(broker_module.MAX_PREAUTH_SOCKETS + broker_module.RESERVED_PREAUTH):
            client = Client(self.port, None, authenticate=False)
            self.addCleanup(client.close)
            held.append(client)
        for _ in range(4):
            with self.assertRaises(AssertionError) as refused:
                Client(self.port, None, authenticate=False)
            self.assertIn(b'503', refused.exception.args[0])
        status, headers, raw = request(self.port, '/v1/status', token=cred)
        self.assertEqual(status, 200)
        # A genuine extension can still authenticate once a pre-auth slot frees up.
        held[0].close()
        self.wait_for(lambda: self.broker._preauth._value >= 1)
        client = Client(self.port, cred)
        self.addCleanup(client.close)
        self.assertEqual(client.ready['type'], 'ready')

    def test_pre_auth_byte_budget(self):
        cred = self.pair()
        client = Client(self.port, None, authenticate=False)
        self.addCleanup(client.close)
        client.send({'type': 'hello', 'protocol': 3, 'pairing': cred.pairing_id, 'nc': proto3.new_nonce(), 'pad': 'x' * 5000})
        self.assertEqual(client.receive(), {'close': 1009})
        self.assertEqual(self.broker._sessions, {})

    def test_pre_auth_fragment_flood(self):
        cred = self.pair()
        client = Client(self.port, None, authenticate=False)
        self.addCleanup(client.close)
        client.sock.sendall(b''.join(masked(b'', 0 if i else 1, final=False) for i in range(100)))
        self.assertIn(client.receive()['close'], (1009, 1008))
        self.assertEqual(self.broker._sessions, {})

    def test_authenticated_socket_leaves_the_general_pool(self):
        cred = self.pair()
        slots = self.broker._server._slots
        client = Client(self.port, cred)
        self.addCleanup(client.close)
        self.wait_for(lambda: slots._value == broker_module.MAX_HANDLERS)
        self.assertEqual(self.broker._authenticated._value, broker_module.MAX_AUTHENTICATED - 1)
        self.assertEqual(self.broker._preauth._value, broker_module.MAX_PREAUTH_SOCKETS)


class WebSocketLimits(unittest.TestCase):
    def setUp(self):
        self.server, self.client = socket.socketpair()
        self.addCleanup(self.server.close)
        self.addCleanup(self.client.close)
        self.ws = WebSocket(self.server, max_message=100000)

    def test_fragment_count_limit(self):
        self.client.sendall(masked(b'a', 1, final=False) + b''.join(masked(b'b', 0, final=False) for _ in range(70)))
        with self.assertRaises(WebSocketError) as error:
            self.ws.receive(timeout=1)
        self.assertEqual(error.exception.code, 1009)

    def test_control_frame_limit(self):
        def drain():   # read the pongs so the server never blocks on a full socket buffer
            try:
                while self.client.recv(65536):
                    pass
            except OSError:
                pass
        threading.Thread(target=drain, daemon=True).start()
        self.client.sendall(b''.join(masked(b'', 10) for _ in range(70)))
        with self.assertRaises(WebSocketError) as error:
            self.ws.receive(timeout=1)
        self.assertEqual(error.exception.code, 1008)

    def test_budget_counts_headers_and_refuses_before_reading_payload(self):
        self.ws.budget = 100
        self.client.sendall(masked(b'x' * 200))
        with self.assertRaises(WebSocketError) as error:
            self.ws.receive(timeout=1)
        self.assertEqual(error.exception.code, 1009)


# --- A8: API listener proof ------------------------------------------------------------------------

class FakeServer:
    def __init__(self, sockets, serving=True):
        self.sockets, self.serving = sockets, serving

    def is_serving(self):
        return self.serving


def fake_gateway(sockets, serving=True, profile_only=False):
    platform = types.SimpleNamespace(API_SERVER='api_server')
    adapter = types.SimpleNamespace(_site=types.SimpleNamespace(_server=FakeServer(sockets, serving)))
    runner = types.SimpleNamespace(adapters={} if profile_only else {'api_server': adapter},
                                   _profile_adapters={'main': {'api_server': adapter}} if profile_only else {})
    run = types.ModuleType('gateway.run')
    run._gateway_runner_ref = lambda: runner
    config = types.ModuleType('gateway.config')
    config.Platform = platform
    return mock.patch.dict(sys.modules, {'gateway.run': run, 'gateway.config': config})


class ApiListenerProof(unittest.TestCase):
    def listening(self, host='127.0.0.1'):
        sock = socket.socket()
        sock.bind((host, 0))
        sock.listen()
        self.addCleanup(sock.close)
        return sock

    def test_proof_needs_this_process_exact_loopback_listener(self):
        sock = self.listening()
        port = sock.getsockname()[1]
        with fake_gateway([sock]):
            self.assertEqual(chat_module.gateway_api_listener(port), (True, None))
            self.assertFalse(chat_module.gateway_api_listener(port + 1)[0])
        with fake_gateway([sock], profile_only=True):
            self.assertTrue(chat_module.gateway_api_listener(port)[0])
        with fake_gateway([sock], serving=False):
            self.assertFalse(chat_module.gateway_api_listener(port)[0])
        wildcard = self.listening('0.0.0.0')
        with fake_gateway([wildcard]):
            ok, reason = chat_module.gateway_api_listener(wildcard.getsockname()[1])
            self.assertFalse(ok)
            self.assertIn('127.0.0.1', reason)
        run = types.ModuleType('gateway.run')
        run._gateway_runner_ref = lambda: None
        with mock.patch.dict(sys.modules, {'gateway.run': run}):
            self.assertFalse(chat_module.gateway_api_listener(port)[0])
        with mock.patch.dict(sys.modules, {'gateway.run': types.ModuleType('gateway.run')}):
            self.assertFalse(chat_module.gateway_api_listener(port)[0])

    def test_foreign_listener_never_receives_the_key(self):
        foreign = self.listening()
        foreign.settimeout(0.3)
        port = foreign.getsockname()[1]
        chat = chat_module.ChromeChat(lambda: 'secret-api-key', port)   # the real check; no gateway here
        self.addCleanup(chat.close)
        self.assertFalse(chat.available())
        self.assertIn('API server', chat.unavailable_reason())
        events = []
        chat.stream({'message': 'hi'}, lambda event, value: events.append((event, value)))
        self.assertEqual(events[-1][0], 'error')
        with self.assertRaises(socket.timeout):
            foreign.accept()   # zero connections: API_SERVER_KEY was never sent anywhere

    def test_status_reports_the_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            hub = Hub(tmp, 0)
            attachment = hub.attach('test', chat_module.ChromeChat(lambda: 'k', 1))
            try:
                code = hub.store.create_code('test')
                body = pair_body(code, port=hub.broker.port)
                status, _, raw = request(hub.broker.port, '/v1/pair', body)
                cred = pair_cred(code, body, json.loads(raw), hub.broker.port)
                chat = json.loads(request(hub.broker.port, '/v1/status', token=cred)[2])['chat']
                self.assertFalse(chat['available'])
                self.assertIn('API server', chat['reason'])
            finally:
                hub.detach(attachment)


# --- A9: fail-closed private state -------------------------------------------------------------------

@unittest.skipIf(os.name == 'nt', 'POSIX checks')
class PrivateState(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def files(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*') if p.is_file())

    def test_symlink_in_the_chain_is_refused_and_nothing_written(self):
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        (self.root / 'profiles').symlink_to(elsewhere.name)
        with self.assertRaises(pairing_module.StateNotPrivate):
            pairing_module.write_command_key(self.root / 'profiles' / 'main' / 'sidecar-chrome', self.root, 'main', 8670)
        self.assertEqual(list(Path(elsewhere.name).iterdir()), [])
        os.mkdir(self.root / 'real')
        os.symlink(self.root / 'real', self.root / 'sidecar-chrome')
        with self.assertRaises(pairing_module.StateNotPrivate):
            PairingStore(self.root / 'sidecar-chrome').create_code('main')
        self.assertEqual(list((self.root / 'real').iterdir()), [])

    def test_symlinked_state_file_is_refused(self):
        store = PairingStore(self.root / 'sidecar-chrome')
        store.create_code('main')
        target = self.root / 'elsewhere.json'
        target.write_text('{}', encoding="utf-8")
        os.unlink(store.path)
        os.symlink(target, store.path)
        with self.assertRaises(pairing_module.StateNotPrivate):
            store.entries()
        self.assertEqual(target.read_text(encoding="utf-8"), '{}')

    def test_file_not_private_after_creation_gets_no_secret(self):
        real = os.fstat

        def loose(fd):
            result = real(fd)
            return os.stat_result((result.st_mode | 0o044,) + tuple(result)[1:])
        with mock.patch.object(pairing_module.os, 'fstat', loose):
            with self.assertRaises(pairing_module.StateNotPrivate):
                pairing_module.write_command_key(self.root / 'sidecar-chrome', self.root, 'main', 8670)
        self.assertEqual(self.files(), [])   # no key, no temporary file

    def test_other_owner_and_shared_root_are_refused(self):
        with mock.patch.object(pairing_module, '_euid', lambda: os.geteuid() + 1):
            with self.assertRaises(pairing_module.StateNotPrivate):
                PairingStore(self.root / 'sidecar-chrome').create_code('main')
        os.chmod(self.root, 0o777)
        self.addCleanup(os.chmod, self.root, 0o700)
        with self.assertRaises(pairing_module.StateNotPrivate) as error:
            PairingStore(self.root / 'sidecar-chrome').create_code('main')
        self.assertIn('writable by other users', error.exception.reason)
        self.assertEqual(self.files(), [])

    def test_volume_ignoring_ownership_is_refused_and_no_broker_starts(self):
        with mock.patch.object(pairing_module, '_mount_info', lambda path: (pairing_module._MNT_IGNORE_OWNERSHIP, 'apfs')):
            with self.assertRaises(pairing_module.StateNotPrivate) as error:
                PairingStore(self.root / 'sidecar-chrome').create_code('main')
            self.assertIn('ignores file ownership', error.exception.reason)
            hub = Hub(self.root / 'sidecar-chrome', 0)
            attachment = hub.attach('main', key_dir=self.root / 'profiles' / 'main' / 'sidecar-chrome')
            self.addCleanup(hub.detach, attachment)
            self.assertIsNone(hub.broker)
            self.assertIn('not private', hub.error)
        self.assertEqual(self.files(), [])

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS statfs')
    def test_mount_info_reads_real_flags(self):
        flags, fstype = pairing_module._mount_info(self.root)
        self.assertIsInstance(flags, int)
        self.assertTrue(fstype)

    def test_group_readable_state_dir_is_tightened(self):
        directory = self.root / 'sidecar-chrome'
        directory.mkdir(mode=0o755)
        os.chmod(directory, 0o755)
        PairingStore(directory).create_code('main')
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)


class WindowsFailClosed(unittest.TestCase):
    SID = 'S-1-5-21-1004336348-1177238915-682003330-1001'

    def security(self, applied=True, readback=None):
        sid = self.SID
        calls = []

        class Security:
            def __init__(self):
                self.sid = sid

            def apply(self, path, sddl):
                calls.append(('apply', Path(path).name, sddl))
                return applied

            def read(self, path):
                calls.append(('read', Path(path).name))
                if readback is not None:
                    return readback
                return pairing_module.private_sddl(sid, Path(path).is_dir()).replace('D:P', 'D:PAI')

            def create_directory(self, path, sddl):   # R2 F1: private descriptor at creation
                calls.append(('mkdir', Path(path).name, sddl))
                os.mkdir(path)
                return True

            def create_file(self, path, sddl):
                calls.append(('create', Path(path).name, sddl))
                return os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        return Security, calls

    def test_readback_must_match_or_nothing_secret_is_written(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for applied, readback in ((False, None), (True, 'O:BAD:P(A;;FA;;;WD)'),
                                  (True, f'O:{self.SID}D:(A;;FA;;;{self.SID})(A;;FA;;;SY)(A;;FA;;;BA)')):
            factory, calls = self.security(applied, readback)
            with mock.patch.object(pairing_module, '_WINDOWS', True), \
                    mock.patch.object(pairing_module, '_windows_security', factory):
                with self.assertRaises(pairing_module.StateNotPrivate):
                    pairing_module.write_command_key(root / 'sidecar-chrome', root, 'main', 8670)
            leftovers = [p for p in root.rglob('*') if p.is_file()]
            self.assertEqual([p.read_bytes() for p in leftovers], [b''] * len(leftovers))   # no key bytes anywhere
            for p in leftovers:
                p.unlink()

    def test_verified_acl_allows_the_write(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        factory, calls = self.security()
        with mock.patch.object(pairing_module, '_WINDOWS', True), \
                mock.patch.object(pairing_module, '_windows_security', factory), \
                mock.patch.object(pairing_module.os, 'chmod', side_effect=AssertionError('chmod on Windows')):
            key = pairing_module.write_command_key(root / 'sidecar-chrome', root, 'main', 8670)
        self.assertTrue(key)
        names = [c[1] for c in calls if c[0] == 'read']
        self.assertIn('sidecar-chrome', names)
        self.assertIn('command-main.key', names)
        self.assertTrue(any(n.startswith('.command-main.key.') for n in names))   # verified before the bytes

    def test_acl_parser(self):
        sid = self.SID
        ok = pairing_module.acl_is_private
        self.assertTrue(ok(pairing_module.private_sddl(sid, True), sid, True))
        self.assertTrue(ok(f'O:{sid}D:PAI(A;OICIID;FA;;;{sid})(A;OICI;0x1f01ff;;;SY)(A;OICI;FA;;;BA)', sid, True))
        for bad in (f'O:BAD:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)',                        # owner
                    f'O:{sid}D:(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)',                      # not protected
                    f'O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)',         # extra ACE
                    f'O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)',                                 # missing ACE
                    f'O:{sid}D:P(D;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)', None, ''):
            self.assertFalse(ok(bad, sid, False), bad)


@unittest.skipUnless(os.name == 'nt', 'real Windows ACLs')
class WindowsRealAcl(unittest.TestCase):
    """A9 on a real NTFS volume: refuse exposed or linked state files instead of repairing them."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dir = self.root / 'sidecar-chrome'
        self.key = pairing_module.write_command_key(self.dir, self.root, 'main', 8670)
        self.path = pairing_module.command_key_path(self.dir, 'main')

    def icacls(self, *args):
        import subprocess
        return subprocess.run(['icacls', str(self.path), *args], check=True, capture_output=True, text=True).stdout

    def test_everyone_readable_key_is_refused_and_left_as_found(self):
        self.icacls('/grant', '*S-1-1-0:(R)')
        self.assertEqual(pairing_module.read_command_key(self.dir, self.root, 'main'), (None, None))
        self.assertIn('Everyone', self.icacls())   # not silently repaired: the exposure stays visible

    def test_symlinked_key_file_is_refused(self):
        target = self.root / 'elsewhere.json'
        target.write_bytes(self.path.read_bytes())
        self.path.unlink()
        try:
            os.symlink(target, self.path)
        except OSError:
            self.skipTest('creating symbolic links needs the privilege or Developer Mode')
        self.assertEqual(pairing_module.read_command_key(self.dir, self.root, 'main'), (None, None))

    def test_older_owner_rights_acl_is_normalized(self):
        security = pairing_module._windows_security()
        self.assertTrue(security.apply(self.path, f'O:{security.sid}D:P(A;;FA;;;OW)'))
        self.assertEqual(pairing_module.read_command_key(self.dir, self.root, 'main'), (self.key, 8670))
        self.assertTrue(pairing_module.acl_is_private(security.read(self.path), security.sid, False))

    def test_binary_bytes_round_trip(self):
        raw = b'\x89PNG\r\n\x1a\n' + bytes(range(256))
        target = self.dir / 'blob.bin'
        pairing_module.write_private(target, raw, self.root)
        self.assertEqual(target.read_bytes(), raw)


# --- B3: sessions ----------------------------------------------------------------------------------

class Sessions(unittest.TestCase):
    def test_derived_from_hermes_context_and_opaque(self):
        with mock.patch.object(plugin, '_session_env', lambda name: ''):
            one = plugin._session('main', 'chat', session_id='sess-1', conversation_id='conv-1')
            self.assertEqual(one, plugin._session('main', 'chat', session_id='sess-2', conversation_id='conv-1'))
            self.assertNotEqual(one, plugin._session('main', 'chat', conversation_id='conv-2'))
            self.assertNotEqual(one, plugin._session('other', 'chat', conversation_id='conv-1'))
            self.assertRegex(one, r'^s-[0-9a-f]{32}$')
            self.assertNotIn('conv-1', one)
            run1 = plugin._session('main', 'cron', session_id='cron_job_20261124_010000', conversation_id='c')
            run2 = plugin._session('main', 'cron', session_id='cron_job_20261124_020000', conversation_id='c')
            self.assertRegex(run1, r'^cron-[0-9a-f]{32}$')
            self.assertNotEqual(run1, run2)   # one id per cron run
            unknown = plugin._session('main', 'unknown')
            self.assertRegex(unknown, r'^u-[0-9a-f]{32}$')
            self.assertNotEqual(unknown, plugin._session('main', 'unknown'))

    def test_session_is_not_a_tool_argument(self):
        from sidecar_chrome_test_plugin.catalog import validate
        with self.assertRaises(ValueError):
            validate('chrome.tabs.list', {'session': 's-' + 'a' * 32})


class SessionInFrames(BrokerBase):
    def test_broker_validates_and_forwards_session(self):
        cred = self.pair()
        _, responder = self.connect(cred)
        self.assertEqual(self.broker.command('chrome.tabs.list', {}, profile='test', session='bad session')['error']['code'],
                         'invalid_args')
        self.assertEqual(responder.commands, [])
        self.broker.command('chrome.tabs.list', {}, profile='test', session='cron-' + 'e' * 32)
        self.assertEqual(responder.commands[-1]['session'], 'cron-' + 'e' * 32)
        self.broker.command('chrome.tabs.list', {}, profile='test')
        self.assertRegex(responder.commands[-1]['session'], r'^u-[0-9a-f]{32}$')


# --- B12 ------------------------------------------------------------------------------------------

class NoLabelsForTheModel(unittest.TestCase):
    def test_failure_never_takes_labels(self):
        import inspect
        self.assertEqual(list(inspect.signature(broker_module.failure).parameters), ['code'])
        for code, message in broker_module.ERROR_MESSAGES.items():
            self.assertNotIn('Labels:', message)


if __name__ == '__main__':
    unittest.main()
