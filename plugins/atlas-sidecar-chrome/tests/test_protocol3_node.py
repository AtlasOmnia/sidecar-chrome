# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Protocol 3 (pairing: 3.3) end to end across the two real implementations: this plugin's broker on an ephemeral
loopback port, driven by the extension's own src/broker-client.js (worker socket) and
sidepanel/broker.mjs (panel pairing and signed HTTP) running under Node 22+
(extension/test/fixtures/p3-node-peer.mjs). Conformance vectors alone cannot catch a field-name or
framing mismatch between the two sides; this does. Only Chrome itself (storage, the extension id and the
Origin header it adds) is faked, plus a fake Hermes API for chat and a fake impostor listener.
"""
import base64
import json
import os
import queue
import re
import shutil
import socket
import subprocess
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from .helpers import EXT, plugin
from .test_integration import BrokerBase
from sidecar_chrome_test_plugin import proto3
from sidecar_chrome_test_plugin.ws import WebSocket, WebSocketError, accept_key

PEER = Path(plugin.__file__).resolve().parents[2] / 'extension' / 'test' / 'fixtures' / 'p3-node-peer.mjs'
WORKER_PEER = PEER.with_name('p3-worker-peer.mjs')
NODE = shutil.which('node')


def node_major():
    try:
        return int(subprocess.run([NODE, '--version'], capture_output=True, text=True, encoding='utf-8', timeout=10).stdout.strip()[1:].split('.')[0])
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


class Peer:
    """The Node process running the real extension code; one JSON line per request/response."""

    def __init__(self, script=PEER):
        env = {'PATH': os.environ.get('PATH', ''), 'SIDECAR_EXTENSION_ID': EXT, 'NODE_NO_WARNINGS': '1'}
        if os.name == 'nt':   # without SystemRoot, Node on Windows aborts at start (CSPRNG assertion)
            env['SYSTEMROOT'] = os.environ.get('SYSTEMROOT', r'C:\Windows')
        self.proc = subprocess.Popen([NODE, str(script)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, encoding='utf-8', env=env)
        self.replies, self.events, self.sequence = queue.Queue(), queue.Queue(), 0
        threading.Thread(target=self._read, daemon=True).start()
        self.next_event('ready')

    def _read(self):
        for line in self.proc.stdout:
            value = json.loads(line)
            (self.events if 'event' in value else self.replies).put(value)

    def call(self, op, timeout=15, **args):
        self.sequence += 1
        self.proc.stdin.write(json.dumps({'id': self.sequence, 'op': op, 'args': args}) + '\n')
        self.proc.stdin.flush()
        reply = self.replies.get(timeout=timeout)
        assert reply['id'] == self.sequence, reply
        return reply

    def ok(self, op, **args):
        reply = self.call(op, **args)
        assert reply['ok'], reply
        return reply['value']

    def next_event(self, kind, timeout=15):
        value = self.events.get(timeout=timeout)
        assert value['event'] == kind, value
        return value

    def close(self):
        if self.proc.poll() is None:
            try:
                self.call('exit', timeout=5)
            except (queue.Empty, OSError, ValueError):
                pass
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            stream.close()


class Impostor:
    """Answers like a protocol-2 broker (bare `ready`, unsigned status) and records everything it hears."""

    def __init__(self):
        self.received = []   # ('http', request line + headers + body) | ('ws', frame text)
        self.server = socket.socket()
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.closed:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(5)
            stream = conn.makefile('rb')
            head = []
            while True:
                line = stream.readline()
                if line in (b'\r\n', b''):
                    break
                head.append(line.decode('latin-1').rstrip('\r\n'))
            headers = {h.split(':', 1)[0].strip().lower(): h.split(':', 1)[1].strip() for h in head[1:] if ':' in h}
            body = stream.read(int(headers.get('content-length', '0') or 0)) if headers.get('content-length') else b''
            self.received.append(('http', '\n'.join(head) + '\n' + body.decode('utf-8', 'replace')))
            if headers.get('upgrade', '').lower() == 'websocket':
                conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                              'Sec-WebSocket-Accept: %s\r\n\r\n' % accept_key(headers['sec-websocket-key'])).encode())
                ws = WebSocket(conn)
                while True:
                    text = ws.receive(timeout=5)
                    self.received.append(('ws', text))
                    if json.loads(text).get('type') == 'hello':
                        ws.send_json({'type': 'ready', 'protocol': 2, 'plugin': '0.2.0', 'profile': 'main', 'profiles': ['main']})
            else:
                raw = json.dumps({'plugin': '0.2.0', 'protocol': 2, 'profile': 'main', 'label': 'Chrome', 'links': ['main'],
                                  'extensionConnected': True, 'chat': {'available': True, 'reason': None}}).encode()
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n'
                             b'Access-Control-Allow-Origin: chrome-extension://' + EXT.encode() +
                             b'\r\nContent-Length: ' + str(len(raw)).encode() + b'\r\n\r\n' + raw)
        except (OSError, WebSocketError, ValueError, KeyError):
            pass
        finally:
            conn.close()

    def close(self):
        self.closed = True
        self.server.close()


class Relay:
    """R3-02: a program on another port that forwards each HTTP request to the real broker (rewriting
    Host, as a non-browser client may) and passes the answer back, recording both directions."""

    def __init__(self, upstream):
        self.upstream, self.seen = upstream, []
        self.server = socket.socket()
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(8)
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(5)
            data = b''
            while b'\r\n\r\n' not in data:
                part = conn.recv(65536)
                if not part:
                    return
                data += part
            head, body = data.split(b'\r\n\r\n', 1)
            length = re.search(rb'(?im)^content-length:\s*(\d+)', head)
            while length and len(body) < int(length.group(1)):
                body += conn.recv(65536)
            head = re.sub(rb'(?im)^host:[^\r\n]*', b'Host: 127.0.0.1:%d' % self.upstream, head)
            with socket.create_connection(('127.0.0.1', self.upstream), timeout=5) as up:
                up.sendall(head + b'\r\n\r\n' + body)
                answer = b''
                while True:
                    part = up.recv(65536)
                    if not part:
                        break
                    answer += part
            self.seen.append((head + b'\r\n\r\n' + body, answer))
            conn.sendall(answer)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.server.close()


@unittest.skipUnless(NODE and node_major() >= 22, 'needs Node 22+ (global WebSocket) to run the real extension code')
class Protocol3AcrossImplementations(BrokerBase):
    def setUp(self):
        super().setUp()
        self.peer = Peer()
        self.addCleanup(self.peer.close)

    def pair_and_connect(self, code=None):
        code = code or self.store.create_code('test', 'Work Chrome')
        answers, real = [], self.store.pair

        def spy(*args, **kwargs):
            answers.append((kwargs.get('port'), real(*args, **kwargs)))
            return answers[-1][1]
        with mock.patch.object(self.store, 'pair', spy):
            paired = self.peer.ok('pair', code=code, port=self.port, label='')
        # R3 P / R4 K2 (protocol 3.3): the real panel's request verified with this broker's port, its label
        # and Chrome profile bound in, and the answer it accepted (proof over profile and label) had no token.
        self.assertEqual([(port, sorted(value)) for port, value in answers],
                         [(self.port, ['label', 'ns', 'pairing', 'profile', 'proof'])])
        stored = paired['stored']
        self.peer.ok('answer', links=['test'])
        status = self.peer.ok('start')
        self.assertEqual(status['state'], 'connected', status)
        return code, stored, status

    def secrets(self, stored, code):
        return [code, code.replace('-', ''), stored['key'], base64.b64encode(bytes.fromhex(stored['key'])).decode()]

    def assert_no_secret(self, text, stored, code):
        for secret in self.secrets(stored, code):
            self.assertNotIn(secret, text)

    def command(self, **kwargs):
        result = {}
        thread = threading.Thread(target=lambda: result.update(self.broker.command('chrome.tabs.list', {}, **kwargs)))
        thread.start()
        event = self.peer.next_event('command')
        thread.join(10)
        return event['message'], result

    def test_pair_connect_command_status_chat_links_and_revocation(self):
        code, stored, status = self.pair_and_connect()
        # A4: the panel kept the pairing id and K only (the token never reaches storage).
        self.assertEqual(sorted(stored), ['brokerPort', 'key', 'label', 'pairedAt', 'pairing', 'profile'])
        entry = self.store.get(stored['pairing'])
        self.assertEqual(entry['k'].hex(), stored['key'])
        self.assertEqual((stored['profile'], stored['label']), ('test', 'Work Chrome'))
        # A2: the worker's frames: secret-free hello, then auth with a proof bound to this port; ready gave the links.
        frames = [w['frame'] for w in self.peer.ok('wire')]
        self.assertEqual(sorted(frames[0]), ['nc', 'pairing', 'protocol', 'type'])
        self.assertEqual((frames[0]['type'], frames[0]['protocol'], frames[0]['pairing']), ('hello', 3, stored['pairing']))
        self.assertEqual(sorted(frames[1]), ['proof', 'type'])
        # 0.2.0: the real worker announces what it enforces; the broker keeps only known features.
        self.assertEqual(frames[2], {'type': 'links', 'profiles': ['test'], 'features': ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1']})
        self.assertEqual(self.broker._sessions[stored['label']].features, frozenset({'scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'}))
        self.assertEqual(status['brokerLinks'], ['test'])
        self.assertEqual(status['label'], 'Work Chrome')
        self.assert_no_secret(json.dumps(frames), stored, code)
        self.assertTrue(self.broker.connected('Work Chrome'))

        # Gateway path: every command frame carries profile, caller and session (B3), never from tool args.
        message, result = self.command(profile='test', caller='chat', session='s-0123456789abcdef')
        self.assertEqual(result, {'ok': True, 'data': {'tabs': [{'id': 1, 'url': 'https://example.test/'}], 'tool': 'chrome.tabs.list'}})
        self.assertEqual((message['profile'], message['caller'], message['session']), ('test', 'chat', 's-0123456789abcdef'))
        message, _ = self.command(profile='test', caller='cron')
        self.assertRegex(message['session'], r'^u-[0-9a-f]{32}$')   # a fresh per-call session, never absent
        # Extension errors come back as the plugin's fixed text.
        self.peer.ok('answer', result={'code': 'LOCAL_ACTION_NEEDS_APPROVAL', 'message': 'page text <b>'})
        _, result = self.command(profile='test', caller='cron', session='cron-a')
        self.assertEqual(result['error']['code'], 'needs_approval')
        self.assertNotIn('page text', json.dumps(result))
        self.peer.ok('answer', result=None)

        # Non-gateway process (A5): the plugin's own _remote with this profile's command key file.
        value = plugin._remote(self.key_dir, self.store.root, 'test', 'chrome.tabs.list', {}, 'cli', None, 's-cli')
        message = self.peer.next_event('command')['message']
        self.assertTrue(value['ok'], value)
        self.assertEqual((message['profile'], message['caller'], message['session']), ('test', 'cli', 's-cli'))

        # A3: signed status through the panel code (proof verified in Node before use).
        health = self.peer.ok('panelStatus')
        self.assertEqual((health['protocol'], health['profile'], health['label'], health['links']), (3, 'test', 'Work Chrome', ['test']))
        self.assertTrue(health['extensionConnected'])
        # Chat stream: the meta proof is checked and stripped by the panel; deltas arrive.
        events = self.peer.ok('chat', body={'message': 'Summarize', 'conversationId': None, 'tab': None})
        self.assertEqual(events[0]['event'], 'meta')
        self.assertNotIn('proof', events[0]['data'])
        self.assertEqual([e['data'].get('text') for e in events if e['event'] == 'delta'], ['Hel', 'lo'])

        # A6: a broker-issued link request allowed in the panel adds a link; links frames can only remove.
        state, label, request = self.broker.request_link('other', 'work chrome')
        self.assertEqual((state, label), ('sent', 'Work Chrome'))
        self.peer.next_event('link_request')
        self.assertEqual(request.wait(10), 'allowed')
        self.assertEqual(self.broker.links('Work Chrome'), {'test', 'other'})
        self.peer.ok('setLinks', links=['test', 'other', 'intruder'])
        self.peer.ok('setLinks', links=['test', 'intruder'])
        self.wait_for(lambda: self.broker.links('Work Chrome') == {'test'})
        time.sleep(0.2)
        self.assertEqual(self.broker.links('Work Chrome'), {'test'}, 'a links frame never adds')

        # Revocation in Hermes: the socket closes and the panel hears a SIGNED "pair again", not "not your broker".
        self.store.unpair('Work Chrome')
        self.broker.disconnect('Work Chrome')
        reply = self.peer.call('panelStatus')
        self.assertFalse(reply['ok'])
        self.assertEqual(reply['error']['status'], 401)
        self.assertFalse(reply['error']['untrusted'])
        self.assertIn('pair again', reply['error']['message'])
        status = self.peer.ok('waitState', states=['offline', 'untrusted'])
        self.assertNotEqual(status['state'], 'untrusted')

    def test_33_label_and_answer_are_bound_with_the_real_panel(self):
        """R4 K2 across implementations: the panel's MAC covers the label it sends (a broker-side rewrite of
        the label fails 401 and stores nothing), its proof check covers the answered profile and label (a
        rewritten answer is refused as untrusted), and a non-ASCII label round-trips byte for byte."""
        real = self.store.pair
        heard = []

        def rewrite_request(extension_id, nc, mac, label=None, chrome_profile=None, *, port):
            heard.append((label, chrome_profile))
            return real(extension_id, nc, mac, 'Attacker', chrome_profile, port=port)
        code = self.store.create_code('test')
        with mock.patch.object(self.store, 'pair', rewrite_request):
            reply = self.peer.call('pair', code=code, port=self.port, label='Work Chrome')
        self.assertFalse(reply['ok'], reply)
        self.assertEqual(heard, [('Work Chrome', None)])
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])

        for field, value in (('profile', 'other'), ('label', 'Home')):
            def rewrite_answer(*args, **kwargs):
                result = real(*args, **kwargs)
                return dict(result, **{field: value}) if result else result
            code = self.store.create_code('test')
            with self.subTest(field=field), mock.patch.object(self.store, 'pair', rewrite_answer):
                reply = self.peer.call('pair', code=code, port=self.port, label='Work Chrome')
                self.assertFalse(reply['ok'], reply)
                self.assertTrue(reply['error']['untrusted'], reply)

        code = self.store.create_code('test')
        paired = self.peer.ok('pair', code=code, port=self.port, label='Al\u2019s Chrome \u00b7 Work')
        self.assertEqual((paired['stored']['label'], paired['stored']['profile']), ('Al\u2019s Chrome \u00b7 Work', 'test'))
        entry = self.store.get(paired['stored']['pairing'])
        self.assertEqual((entry['label'], entry['k'].hex()), ('Al\u2019s Chrome \u00b7 Work', paired['stored']['key']))

    def test_pairing_relayed_from_another_port_is_refused_with_nothing_learned(self):
        """R3-02 end to end with the real panel code: pointed at a relay on port Q that forwards to the
        broker on P, pairing fails (the MAC binds Q), nothing is stored and the relay saw no secret; the
        same code then pairs directly on P."""
        code = self.store.create_code('test', 'Work Chrome')
        relay = Relay(self.port)
        self.addCleanup(relay.close)
        reply = self.peer.call('pair', code=code, port=relay.port, label='')
        self.assertFalse(reply['ok'], reply)
        self.assertEqual(len(relay.seen), 1, relay.seen)
        self.assertEqual(json.loads(relay.seen[0][1].split(b'\r\n\r\n', 1)[1]), {'error': {'code': 'pair_failed'}})
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])   # the code survives for the real port
        _, stored, status = self.pair_and_connect(code)
        self.assertEqual(status['state'], 'connected')
        heard = json.dumps([(b.decode('latin-1'), a.decode('latin-1')) for b, a in relay.seen])
        self.assert_no_secret(heard, stored, code)

    def test_impostor_after_pairing_gets_no_secret_and_is_named(self):
        code, stored, _ = self.pair_and_connect()
        impostor = Impostor()
        self.addCleanup(impostor.close)
        # The worker is pointed at the impostor's port (as if Hermes were down and something else held it).
        self.peer.ok('setPort', port=impostor.port)
        status = self.peer.ok('refresh')
        self.assertEqual(status['state'], 'untrusted')
        self.assertEqual(status['lastError'], "This isn't your Hermes broker")
        reply = self.peer.call('panelStatus')
        self.assertFalse(reply['ok'])
        self.assertTrue(reply['error']['untrusted'], reply)
        reply = self.peer.call('chat', body={'message': 'secret plan', 'conversationId': None, 'tab': None})
        self.assertFalse(reply['ok'])
        heard = json.dumps(impostor.received)
        self.assert_no_secret(heard, stored, code)
        self.assertNotIn('secret plan', heard)                    # chat content never left the panel
        frames = [json.loads(text) for kind, text in impostor.received if kind == 'ws']
        self.assertEqual([f['type'] for f in frames], ['hello'])  # nothing after a bare ready
        self.assertNotIn('/v1/chat', heard)
        # The real broker on its own port is still trusted (a port change is revalidated by a signed probe).
        self.peer.ok('probePort', port=self.port)
        self.assertEqual(self.peer.ok('refresh')['state'], 'connected')



@unittest.skipUnless(NODE and node_major() >= 22, 'needs Node 22+ (global WebSocket) to run the real extension code')
class ReadSetAcrossImplementations(BrokerBase):
    """R2 G3 end to end: a read through the REAL worker (background.js, local gate, broker-client.js)
    reaches this broker as `flow`, lands in the (profile, session) read set, and after a worker restart
    that lost the extension's own copy, the broker's `reads` still make a cross-origin write ask."""

    def setUp(self):
        super().setUp()
        self.peer = Peer(WORKER_PEER)
        self.addCleanup(self.peer.close)

    def run_command(self, tool, args, session, caller='chat'):
        result, thread = {}, None
        thread = threading.Thread(target=lambda: result.update(self.broker.command(
            tool, args, profile='test', caller=caller, session=session)))
        thread.start()
        return thread, result

    def test_read_then_write_asks_across_a_worker_restart(self):
        code = self.store.create_code('test', 'Work Chrome')
        self.assertEqual(self.peer.ok('pair', code=code, port=self.port, label='')['storedKeys'],
                         ['brokerPort', 'key', 'label', 'pairedAt', 'pairing', 'profile'])
        self.assertEqual(self.peer.ok('start')['state'], 'connected')
        tabs = self.peer.ok('tabs')
        session, control = 's-' + 'a' * 32, 's-' + 'b' * 32

        # Read page A (mail.example) in `session`: the result frame carries the origin as `flow`.
        thread, result = self.run_command('chrome.dom.snapshot', {'tabId': tabs['mail']}, session)
        thread.join(15)
        self.assertTrue(result.get('ok'), result)
        self.assertEqual(self.broker.reads(('test', session)), ['https://mail.example'])
        frames = [f for f in self.peer.ok('wire') if f.get('type') == 'result']
        self.assertEqual(frames[-1]['flow'], ['https://mail.example'])
        self.assertNotIn('flow', json.dumps(result['data']))   # flow never reaches the tool result

        # MV3 worker stop + the extension's own session copy lost: only the broker remembers the read.
        self.assertTrue(self.peer.ok('sessionKeys'), 'the worker kept its own copy in session storage')
        self.assertEqual(self.peer.ok('restart', clearSession=True)['state'], 'connected')
        self.assertEqual(self.peer.ok('sessionKeys'), [])

        # A session that read nothing types into page B without a prompt (control).
        thread, result = self.run_command('chrome.type', {'tabId': tabs['other'], 'selector': '#q', 'text': 'hello'}, control)
        thread.join(15)
        self.assertTrue(result.get('ok'), result)
        before = self.peer.ok('effects')

        # The same session that read A now types into B: the worker asks (data-flow card names A).
        thread, result = self.run_command('chrome.type', {'tabId': tabs['other'], 'selector': '#q', 'text': 'wire details'}, session)
        cards = self.peer.ok('pending')
        self.assertEqual(len(cards), 1, cards)
        self.assertIn('https://mail.example', cards[0]['text'])
        self.assertTrue(cards[0]['dataFlow'], cards[0])
        self.assertEqual(self.peer.ok('effects'), before, 'nothing reached the page while asking')
        self.peer.ok('decide', id=cards[0]['id'], decision='deny')
        thread.join(15)
        self.assertEqual(result['error']['code'], 'denied')
        self.assertEqual(self.peer.ok('effects'), before, 'denied: nothing reached the page')


if __name__ == '__main__':
    unittest.main()
