# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
import json
import os
import socket
import stat
import struct
import tempfile
import time
import unittest

from pathlib import Path

from .helpers import PairingStore, EXT, PORT, WebSocket, WebSocketError, frame, masked, pair_body, pair_cred, pair_proof, without_seen
from sidecar_chrome_test_plugin import proto3
from sidecar_chrome_test_plugin.pairing import StateNotPrivate
from sidecar_chrome_test_plugin.ws import accept_key, Closed
from sidecar_chrome_test_plugin.catalog import TOOLS, validate
from sidecar_chrome_test_plugin.chat_bridge import SecretProvider, SecretUnavailable, valid_header_secret


def pair(store, code, ext=EXT, label=None, chrome_profile=None, nc=None):
    extra = {k: v for k, v in (('label', label), ('chromeProfile', chrome_profile)) if v is not None}
    body = pair_body(code, ext, nc, port=PORT, **extra)   # R4 K2: label/chromeProfile are in the MAC
    return store.pair(ext, body['nc'], body['mac'], label, chrome_profile, port=PORT)


CODE_RE = r'^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$'


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = [1000]
        self.p = PairingStore(self.tmp.name, lambda: self.now[0])

    def test_code_shape_k_only_and_permissions(self):
        code = self.p.create_code('test')
        self.assertRegex(code, CODE_RE)   # R2 P1: 12 symbols (60 bits)
        body = pair_body(code, port=PORT)
        result = self.p.pair(EXT, body['nc'], body['mac'], port=PORT)
        self.assertEqual(set(result), {'pairing', 'profile', 'label', 'ns', 'proof'})   # R3 P: no token
        token = pair_cred(code, body, result, PORT).token
        self.assertEqual((result['profile'], result['label']), ('test', 'Chrome'))
        state = self.p.path.read_text(encoding="utf-8")
        self.assertNotIn(token, state)
        self.assertNotIn(proto3.sha256_hex(token.encode()), state)
        self.assertNotIn(code, state)   # consumed codes are gone
        entry = self.p.get(result['pairing'])
        self.assertEqual(entry['k'], proto3.derive_k(token))   # A1: K per pairing
        self.assertEqual({k: v for k, v in entry.items() if k != 'k'},
                         {'id': result['pairing'], 'label': 'Chrome', 'extensionId': EXT, 'createdAt': 1000,
                          'profile': 'test', 'links': ['test']})
        self.assertIsNone(self.p.get('A' * 22))
        self.assertIsNone(pair(self.p, code))
        if os.name != 'nt':
            for path in self.p.directory.iterdir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_proof_lets_the_extension_check_the_broker_knew_the_code(self):
        code = self.p.create_code('test')
        nc = proto3.new_nonce()
        result = pair(self.p, code, nc=nc)
        self.assertEqual(result['proof'], pair_proof(code, EXT, nc, result['ns'], PORT, result['pairing'], result['profile'], result['label']))

    def test_wrong_attempts_change_nothing_and_codes_expire(self):
        """R2 P3: no "void after N" (that let anyone void every code); wrong MACs change nothing but the
        seen-nc list of each live code (R4 K2), so the codes stay usable."""
        mine, other = self.p.create_code('test'), self.p.create_code('other')
        before = without_seen(self.p)
        for _ in range(10):
            self.assertIsNone(self.p.pair(EXT, proto3.new_nonce(), '0' * 64, port=PORT))
        self.assertEqual(without_seen(self.p), before)   # no other side effect
        self.assertEqual([len(c['seen']) for c in json.loads(self.p.path.read_text(encoding="utf-8"))['pending'].values()], [10, 10])
        self.assertEqual(pair(self.p, mine)['profile'], 'test')
        self.assertEqual(pair(self.p, other)['profile'], 'other')
        code = self.p.create_code('test')
        self.now[0] += 600
        self.assertIsNone(pair(self.p, code))

    def test_mac_binds_extension_and_nonce(self):
        code = self.p.create_code('test')
        body = pair_body(code, port=PORT)
        self.assertIsNone(self.p.pair('b' * 32, body['nc'], body['mac'], port=PORT))   # other extension
        self.assertIsNone(self.p.pair(EXT, proto3.new_nonce(), body['mac'], port=PORT))  # other nonce
        self.assertIsNone(self.p.pair(EXT, body['nc'], body['mac'], port=PORT + 1))     # other port (R3 P)
        # R4 K2: those attempts spent body's nc for this code; a fresh request (new nc) pairs.
        self.assertIsNone(self.p.pair(EXT, body['nc'], body['mac'], port=PORT))
        body = pair_body(code, port=PORT)
        self.assertIsNotNone(self.p.pair(EXT, body['nc'], body['mac'], port=PORT))

    def test_cross_instance_repair_unpair(self):
        other = PairingStore(self.tmp.name, lambda: self.now[0])
        first = pair(other, self.p.create_code('test'))
        self.assertIsNotNone(self.p.get(first['pairing']))
        new = pair(other, self.p.create_code('test'), 'b' * 32)   # same label "Chrome": replaced
        self.assertIsNone(self.p.get(first['pairing']))
        self.assertIsNotNone(self.p.get(new['pairing']))
        self.assertTrue(other.unpair('Chrome'))
        self.assertFalse(other.unpair('Chrome'))
        self.assertIsNone(self.p.get(new['pairing']))
        # Revoked pairings keep their K for 30 days only to sign "pair again" answers (never to authenticate).
        self.assertEqual(self.p.extension_ids(), {EXT, 'b' * 32})
        self.assertIsNotNone(self.p.revoked(first['pairing']))
        self.now[0] += 30 * 24 * 3600 + 1
        self.assertIsNone(self.p.revoked(new['pairing']))
        self.assertEqual(self.p.extension_ids(), set())

    def test_several_pairings_labels_and_creators(self):
        a = pair(self.p, self.p.create_code('main', 'Work'))
        b = pair(self.p, self.p.create_code('moderation'), label='Mod account')
        c = pair(self.p, self.p.create_code('main'), chrome_profile='me@example.com')
        self.assertEqual([(x['label'], x['profile']) for x in (a, b, c)],
                         [('Work', 'main'), ('Mod account', 'moderation'), ('me@example.com', 'main')])
        self.assertEqual(sorted(e['label'] for e in self.p.entries()), ['Mod account', 'Work', 'me@example.com'])
        self.assertEqual(self.p.get(b['pairing'])['label'], 'Mod account')
        code_one, code_two = self.p.create_code('one'), self.p.create_code('two')
        self.assertEqual(pair(self.p, code_two, label='Two')['profile'], 'two')
        self.assertEqual(pair(self.p, code_one, label='One')['profile'], 'one')
        code = self.p.create_code('main')
        for label in ('', ' padded', 'x' * 41, 'tab\there', 5):
            with self.subTest(label=label):
                self.assertIsNone(pair(self.p, code, label=label))
        self.assertIsNotNone(pair(self.p, code, label='x' * 40))
        with self.assertRaises(ValueError):
            self.p.create_code('main', 'bad\nlabel')
        with self.assertRaises(ValueError):
            self.p.create_code('../main')

    def test_links_are_broker_authoritative(self):
        pair(self.p, self.p.create_code('main'))
        self.assertEqual(self.p.links('Chrome'), {'main'})   # the creator only
        self.assertTrue(self.p.add_link('Chrome', 'moderation'))
        self.assertEqual(self.p.links('Chrome'), {'main', 'moderation'})
        self.assertFalse(self.p.add_link('Missing', 'main'))
        self.assertFalse(self.p.add_link('Chrome', '../x'))
        self.assertTrue(self.p.remove_links('Chrome', ['moderation', 'never-linked']))
        self.assertEqual(self.p.links('Chrome'), {'main'})

    def test_invalid_extension_types_corrupt_state(self):
        code = self.p.create_code('test')
        body = pair_body(code, port=PORT)
        for ext in ('x' * 32, EXT + '/', None, [], ''):
            self.assertIsNone(self.p.pair(ext, body['nc'], body['mac'], port=PORT))
        for bad in ((EXT, 'short', body['mac']), (EXT, body['nc'], 'XYZ'), (EXT, None, body['mac'])):
            self.assertIsNone(self.p.pair(*bad, port=PORT))
        for port in (None, '8670', 0, 65536, True):
            self.assertIsNone(self.p.pair(EXT, body['nc'], body['mac'], port=port))
        self.p.path.write_text('not JSON', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, 'pairing.json'):
            self.p.entries()
        self.assertEqual(self.p.path.read_text(encoding="utf-8"), 'not JSON')

    @unittest.skipIf(os.name == 'nt' or (hasattr(os, 'geteuid') and os.geteuid() == 0), 'POSIX non-root permissions')
    def test_unreadable_state_is_not_overwritten(self):
        code = self.p.create_code('test')
        before = self.p.path.read_bytes()
        os.chmod(self.p.path, 0)
        self.addCleanup(os.chmod, self.p.path, 0o600)
        for action in (lambda: pair(self.p, code), lambda: self.p.create_code('test'), lambda: self.p.entries()):
            with self.assertRaises((PermissionError, StateNotPrivate, ValueError)):
                action()
        os.chmod(self.p.path, 0o600)
        self.assertEqual(self.p.path.read_bytes(), before)
        self.assertIsNotNone(pair(self.p, code))

    def test_protocol_two_state_becomes_repair_needed(self):
        import hashlib, json as _json
        token = 't' * 43
        self.p.create_code('test')   # creates the private directory
        self.p.path.write_text(_json.dumps({'pairings': [{'label': 'Chrome', 'tokenHash': hashlib.sha256(token.encode()).hexdigest(),
                                                          'extensionId': EXT, 'createdAt': 5, 'profile': 'main'}],
                                            'pending': {'main': {'hash': 'x' * 64, 'expiresAt': 9e9, 'attempts': 0}}}), encoding="utf-8")
        self.assertEqual(self.p.entries(), [])
        self.assertEqual(self.p.legacy_entries(), [{'label': 'Chrome', 'extensionId': EXT, 'createdAt': 5, 'profile': 'main'}])
        self.assertEqual(self.p.extension_ids(), {EXT})   # so the old extension gets "pair again"
        # Pairing again with that label replaces the legacy entry.
        pair(self.p, self.p.create_code('main'))
        self.assertEqual(self.p.legacy_entries(), [])
        self.assertEqual([e['label'] for e in self.p.entries()], ['Chrome'])

    def test_command_key_files(self):
        from sidecar_chrome_test_plugin.pairing import read_command_key, write_command_key, drop_command_key
        root = Path(self.tmp.name)
        directory = root / 'profiles' / 'main' / 'sidecar-chrome'
        key = write_command_key(directory, root, 'main', 8670)
        self.assertEqual(read_command_key(directory, root, 'main'), (key, 8670))
        self.assertEqual(read_command_key(directory, root, 'other'), (None, None))
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE((directory / 'command-main.key').stat().st_mode), 0o600)
        new = write_command_key(directory, root, 'main', 8670)
        self.assertNotEqual(new, key)
        drop_command_key(directory, root, 'main', key)             # an older key never removes a newer one
        self.assertEqual(read_command_key(directory, root, 'main')[0], new)
        drop_command_key(directory, root, 'main', new)
        self.assertFalse((directory / 'command-main.key').exists())

    def test_one_time_code_concurrent_consumption(self):
        import concurrent.futures
        code = self.p.create_code('test')
        body = pair_body(code, port=PORT)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            results = list(pool.map(lambda _: self.p.pair(EXT, body['nc'], body['mac'], port=PORT), range(8)))
        self.assertEqual(sum(x is not None for x in results), 1)


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = PairingStore(os.path.join(self.tmp.name, 'sidecar-chrome'))
        self.legacy_dir = os.path.join(self.tmp.name, 'profiles', 'moderation', 'sidecar-chrome')

    def legacy(self, token, extension=EXT):
        """A PRIVATE protocol-1 folder (R3 B1: only such a folder is read and emptied)."""
        import hashlib, json as _json
        from sidecar_chrome_test_plugin.pairing import write_private
        write_private(os.path.join(self.legacy_dir, 'pairing.json'), _json.dumps(
            {'tokenHash': hashlib.sha256(token.encode()).hexdigest(), 'extensionId': extension,
             'createdAt': 7, 'pending': {'hash': 'x', 'expiresAt': 9e9, 'attempts': 0}}), self.tmp.name)
        write_private(os.path.join(self.legacy_dir, 'command.key'), 'stale', self.tmp.name)

    def test_profile_pairing_moves_to_root_as_repair_needed(self):
        self.legacy('legacy-token')
        self.assertTrue(self.root.migrate(self.legacy_dir, 'moderation'))
        self.assertEqual(self.root.legacy_entries(),
                         [{'label': 'Chrome', 'extensionId': EXT, 'createdAt': 7, 'profile': 'moderation'}])
        self.assertEqual(self.root.entries(), [])
        self.assertEqual(sorted(os.listdir(self.legacy_dir)), [])  # pairing.json and stale command.key gone
        self.assertFalse(self.root.migrate(self.legacy_dir, 'moderation'))

    def test_label_collision_gets_profile_suffix(self):
        pair(self.root, self.root.create_code('default'))
        self.legacy('legacy-token')
        self.root.migrate(self.legacy_dir, 'moderation')
        self.assertEqual(self.root.legacy_entries()[0]['label'], 'Chrome (moderation)')
        self.assertEqual(len(self.root.entries()), 1)

    def test_root_itself_is_not_migrated(self):
        self.assertFalse(self.root.migrate(self.root.directory, 'default'))


class WebSocketTests(unittest.TestCase):
    def setUp(self):
        self.server, self.client = socket.socketpair()
        self.server.settimeout(1)
        self.client.settimeout(1)
        self.addCleanup(self.server.close)
        self.addCleanup(self.client.close)
        self.ws = WebSocket(self.server, max_message=100000)

    def test_rfc_handshake_vector(self):
        self.assertEqual(accept_key('dGhlIHNhbXBsZSBub25jZQ=='), 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=')
        for value in ('bad', '', 'AAAA', None, 'é'):
            with self.subTest(value=value), self.assertRaises(WebSocketError):
                accept_key(value)

    def test_masked_text(self):
        self.client.sendall(masked('hello €'.encode()))
        self.assertEqual(self.ws.receive(), 'hello €')

    def test_extended_lengths(self):
        import threading
        for size in (125, 126, 65535, 65536):
            with self.subTest(size=size):
                thread = threading.Thread(target=self.client.sendall, args=(masked(b'x' * size),))
                thread.start()
                self.assertEqual(self.ws.receive(), 'x' * size)
                thread.join(2)
                self.assertFalse(thread.is_alive())

    def test_fragmentation_multibyte_and_interleaved_ping_pong(self):
        self.client.sendall(masked(b'A\xe2', final=False) + masked(b'ping', 9) + masked(b'pong', 10) + masked(b'\x82\xacB', 0))
        self.assertEqual(self.ws.receive(), 'A€B')
        self.assertEqual(self.client.recv(100), frame(b'ping', 10))

    def test_protocol_refusals(self):
        values = [frame(b'unmasked'), masked(b'x', 2), masked(b'x', 0),
                  masked(b'x', 9, False), masked(b'x' * 126, 9), masked(b'\xff'),
                  masked(b'\x00', 8), masked(struct.pack('!H', 1005), 8),
                  masked(struct.pack('!H', 1000) + b'\xff', 8),
                  b'\xc1\x80' + b'1234', b'\x81\xfe\x00\x01',
                  b'\x81\xff' + struct.pack('!Q', (1 << 63))]
        for raw in values:
            with self.subTest(raw=raw[:12]):
                self.client.sendall(raw)
                with self.assertRaises(WebSocketError):
                    self.ws.receive(timeout=.1)
                # malformed frames can leave unread bytes; fresh pair for next case
                self.server.close()
                self.client.close()
                self.server, self.client = socket.socketpair()
                self.addCleanup(self.server.close)
                self.addCleanup(self.client.close)
                self.ws = WebSocket(self.server, max_message=100000)

    def test_nested_data_fragment_refused(self):
        self.client.sendall(masked(b'a', final=False) + masked(b'b'))
        with self.assertRaises(WebSocketError):
            self.ws.receive()

    def test_size_limit_before_payload_and_cumulative(self):
        self.ws.max_message = 5
        self.client.sendall(masked(b'1234', final=False) + masked(b'56', 0))
        with self.assertRaises(WebSocketError) as exc:
            self.ws.receive()
        self.assertEqual(exc.exception.code, 1009)

    def test_declared_giant_frame_refused_without_allocation(self):
        self.client.sendall(b'\x81\xff' + struct.pack('!Q', 1 << 40))
        with self.assertRaises(WebSocketError) as exc:
            self.ws.receive()
        self.assertEqual(exc.exception.code, 1009)

    def test_close_echo_and_server_close(self):
        self.client.sendall(masked(struct.pack('!H', 1000) + b'bye', 8))
        with self.assertRaises(Closed):
            self.ws.receive()
        self.assertEqual(self.client.recv(100), frame(struct.pack('!H', 1000) + b'bye', 8))
        self.ws.close(4409)  # handshake already complete: no second close frame, just EOF
        self.assertEqual(self.client.recv(100), b'')

    def test_server_initiated_close(self):
        self.ws.close(4409)
        self.assertEqual(self.client.recv(100), frame(struct.pack('!H', 4409), 8))
        self.assertEqual(self.client.recv(100), b'')
        with self.assertRaises(WebSocketError):
            self.ws.send_json({'late': True})

    def test_unmask_matches_bytewise_xor(self):
        from sidecar_chrome_test_plugin.ws import unmask
        mask = b'\x9a\x01\xff\x37'
        for size in (0, 1, 3, 4, 5, 1000, 65537):
            raw = os.urandom(size)
            self.assertEqual(unmask(raw, mask), bytes(b ^ mask[i % 4] for i, b in enumerate(raw)))

    def test_large_message_near_limit_is_fast(self):
        import threading
        self.ws.max_message = 16 * 1024 * 1024
        payload = b'y' * (8 * 1024 * 1024)
        thread = threading.Thread(target=self.client.sendall, args=(masked(payload),))
        start = time.monotonic()
        thread.start()
        self.assertEqual(len(self.ws.receive(timeout=10)), len(payload))
        thread.join(5)
        self.assertLess(time.monotonic() - start, 5)

    def test_default_limit_is_16_mib(self):
        from sidecar_chrome_test_plugin.ws import MAX_MESSAGE
        self.assertEqual(MAX_MESSAGE, 16 * 1024 * 1024)
        ws = WebSocket(self.server)
        self.client.sendall(b'\x81\xff' + struct.pack('!Q', MAX_MESSAGE + 1))
        with self.assertRaises(WebSocketError) as exc:
            ws.receive()
        self.assertEqual(exc.exception.code, 1009)

    def test_server_json_and_absolute_timeout(self):
        self.ws.send_json({'ok': True})
        self.assertEqual(self.client.recv(100), frame(b'{"ok":true}'))
        start = time.monotonic()
        with self.assertRaises(socket.timeout):
            self.ws.receive(timeout=.03)
        self.assertLess(time.monotonic() - start, .5)

    def test_eof(self):
        self.client.close()
        with self.assertRaises(Closed):
            self.ws.receive()


class CatalogTests(unittest.TestCase):
    def test_exact_tools_and_names(self):
        self.assertEqual(len(TOOLS), 47)   # 0.4.0: 35 generic + 9 chrome_mail_* tools; 0.4.2: + 2 mail tab tools
        self.assertEqual(len({x['name'] for x in TOOLS}), 47)
        by = {x['canonical']: x['name'] for x in TOOLS}
        self.assertNotIn('chrome.debugger.command', by)
        self.assertNotIn('chrome.evaluate', by)   # not offered in v1 (no dead tool for the model)
        self.assertEqual(by['chrome.clickByText'], 'chrome_click_by_text')
        self.assertEqual(by['chrome.typeIntoField'], 'chrome_type_into_field')
        self.assertEqual(by['chrome.visual.cursor.move'], 'chrome_visual_cursor_move')

    def test_generator_excludes_debugger_and_evaluate(self):
        from sidecar_chrome_test_plugin import tools_gen
        names = sorted(x['canonical'] for x in TOOLS if not x['canonical'].startswith('chrome.mail.')) + ['chrome.debugger.command', 'chrome.evaluate']
        source = {'tools': [{'name': n, 'description': 'd', 'input_schema': {'type': 'object'}} for n in names]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'tools.json'
            path.write_text(json.dumps(source), encoding='utf-8')
            generated = tools_gen.generate(path)
            self.assertEqual(sorted(x['canonical'] for x in generated), sorted(x['canonical'] for x in TOOLS))
            source['tools'].pop(0)
            path.write_text(json.dumps(source), encoding='utf-8')
            with self.assertRaises(ValueError):
                tools_gen.generate(path)

    def test_include_details_offered_on_tab_and_window_lists(self):
        # R2 G2: tab lists are origin-only unless the model asks for details; with
        # additionalProperties:false the model can only ask if the schema offers it.
        from sidecar_chrome_test_plugin import tools_gen
        text = ('origin only by default; includeDetails returns title and full URL and counts as reading '
                'every returned site; needed for title/url filters')
        for canonical in ('chrome.tabs.list', 'chrome.tabs.query', 'chrome.windows.list'):
            with self.subTest(tool=canonical):
                spec = {x['canonical']: x for x in TOOLS}[canonical]['parameters']['properties']['includeDetails']
                self.assertEqual(spec, {'type': 'boolean', 'description': text})
                validate(canonical, {'includeDetails': True})
                validate(canonical, {'includeDetails': False})
                with self.assertRaises(ValueError):
                    validate(canonical, {'includeDetails': 'yes'})
        self.assertNotIn('includeDetails', {x['canonical']: x for x in TOOLS}['chrome.navigate']['parameters']['properties'])
        # The generator applies the same override (so --check stays consistent).
        names = sorted(x['canonical'] for x in TOOLS if not x['canonical'].startswith('chrome.mail.'))
        source = {'tools': [{'name': n, 'description': 'd', 'input_schema': {'type': 'object'}} for n in names]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'tools.json'
            path.write_text(json.dumps(source), encoding='utf-8')
            generated = {x['canonical']: x for x in tools_gen.generate(path)}
        for canonical in ('chrome.tabs.list', 'chrome.tabs.query', 'chrome.windows.list'):
            self.assertEqual(generated[canonical]['parameters']['properties']['includeDetails']['type'], 'boolean')
        self.assertNotIn('includeDetails', generated['chrome.navigate']['parameters']['properties'])

    def test_r23_typing_and_click_descriptions_explain_targets(self):
        by = {x['name']: x for x in TOOLS}
        typing = by['chrome_type_into_field']['description']
        for phrase in ('contenteditable', 'role=textbox', 'nodeId (from chrome_find_element)', 'editor_rejected_text',
                       'target_ambiguous', 'target_not_editable'):
            self.assertIn(phrase, typing)
        self.assertIn('rich-text editor', by['chrome_type']['description'])
        click = by['chrome_click']['description']
        self.assertIn('index, exact and button are not', click)
        # The reasonable calls the description recommends validate; the extra keys it warns about do not.
        validate('chrome.click', {'tabId': 1, 'selector': '#post'})
        validate('chrome.click', {'tabId': 1, 'nodeId': 'h1-abc'})
        for extra in ({'index': 0}, {'exact': True}, {'button': 0}):
            with self.assertRaises(ValueError):
                validate('chrome.click', {'tabId': 1, 'selector': '#post', **extra})

    def test_validation(self):
        validate('chrome.tabs.query', {'active': True, 'url': ['https://example.invalid/*']})
        validate('chrome.keypress', {'selector': 'input', 'keys': ['Enter']})
        for tool, args in [('chrome.navigate', {}), ('chrome.tabs.activate', {'tabId': True}),
                           ('chrome.tabs.list', {'unexpected': 1}), ('chrome.evaluate', {'expression': 5}),
                           ('chrome.tabs.query', {'approved': True}), ('chrome.tabs.query', {'x': float('nan')}),
                           ('chrome.tabs.list', {'timeoutMs': 0}), ('chrome.tabs.list', {'timeoutMs': 90001}),
                           ('chrome.debugger.command', {}), ('chrome.tabs.close', {'tabIds': [True]})]:
            with self.subTest(tool=tool, args=args), self.assertRaises(ValueError):
                validate(tool, args)


class SecretTests(unittest.TestCase):
    def test_secret_cache_scope_and_fail_closed(self):
        values = iter(['key', SecretUnavailable(), '', 'new', RuntimeError('private')])
        def read():
            value = next(values)
            if isinstance(value, Exception):
                raise value
            return value
        secret = SecretProvider(read)
        self.assertEqual(secret(), 'key')
        self.assertNotIn('key', repr(secret))
        self.assertEqual(secret(), 'key')
        self.assertIsNone(secret())
        self.assertEqual(secret(), 'new')
        self.assertIsNone(secret())
        secret.clear()

    def test_invalid_header_secret(self):
        for value in ('x\r\nHeader: y', 'é', ' ', '', None):
            self.assertFalse(valid_header_secret(value))
        self.assertTrue(valid_header_secret('valid-key'))
