# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Security round 3 regressions, plugin side (docs/SECURITY-DECISIONS-R3.md P, B1-B5).

Each refusal test also asserts that nothing happened: no state written, no file read or deleted, no
rate-limit token or PBKDF2 derivation spent, no other pairing disturbed. Peers are loopback, synthetic
and stdlib; Windows behaviour is mocked here (ACL double, fake kernel32) plus one real-Windows class.
"""
import ctypes
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest import mock

from .helpers import (EXT, ORIGIN, PORT, Cred, PairingStore, pair31_body, pair_body, pair_cred, pair32_body, plugin,
                      proof_ok, request, without_seen)
from .test_integration import BrokerBase
from .test_security_r2 import OTHER_EXT, CountingKeys, FakeSecurity, REPO, VECTORS
from .test_state_location import WIDENED_HERMES_HOME, FOREIGN_MODIFY, Applying, tree
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import location as location_module
from sidecar_chrome_test_plugin import pairing as pairing_module
from sidecar_chrome_test_plugin import proto3
from sidecar_chrome_test_plugin.pairing import PairProtocolOutdated, StateNotPrivate, write_private


def hm(key, msg):
    return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).hexdigest()


def run_windows(security, action):
    with mock.patch.object(pairing_module, '_WINDOWS', True), \
            mock.patch.object(pairing_module, '_windows_security', security), \
            mock.patch.object(pairing_module.os, 'chmod', side_effect=AssertionError('chmod on Windows')):
        return action()


# --- P: protocol 3.2 pairing ------------------------------------------------------------------------

class Vectors32(unittest.TestCase):
    """docs/protocol3-vectors.json 'pair32', recomputed independently of proto3, then against proto3."""

    def setUp(self):
        self.v = json.loads(VECTORS.read_text(encoding='utf-8'))
        self.p = self.v['pair32']

    def test_pair32_recomputed(self):
        p = self.p
        self.assertEqual(p['extensionId'], (REPO / 'extension' / 'EXTENSION_ID.txt').read_text(encoding="utf-8").strip())
        self.assertEqual(p['salt_utf8'], 'sidecar-chrome/pair|%s|%s' % (p['extensionId'], p['nc']))
        pk = hashlib.pbkdf2_hmac('sha256', p['code'].encode(), p['salt_utf8'].encode(), 600000, 32)
        self.assertEqual((p['iterations'], pk.hex()), (600000, p['pk_hex']))
        self.assertEqual(p['mac_msg'], 'pair|%s|%s|%s' % (p['extensionId'], p['nc'], p['port']))
        self.assertEqual(p['mac'], hm(pk, p['mac_msg']))
        self.assertEqual(p['proof_msg'], 'pair-ok|%s|%s|%s|%s' % (p['nc'], p['ns'], p['port'], p['pairing']))
        self.assertEqual(p['proof'], hm(pk, p['proof_msg']))
        self.assertEqual(p['t_msg'], 'pair-key|%s|%s|%s|%s' % (p['nc'], p['ns'], p['port'], p['pairing']))
        self.assertEqual(p['t'], hm(pk, p['t_msg']))
        self.assertEqual(p['k_hex'], hm(p['t'].encode(), 'sidecar-chrome/k1'))
        # The same values through the plugin's own (legacy 3.2) functions.
        self.assertEqual(proto3.pair_key(p['code'], p['extensionId'], p['nc']), pk)
        self.assertEqual(proto3.pair32_mac(pk, p['extensionId'], p['nc'], p['port']), p['mac'])
        self.assertEqual(proto3.pair32_mac(pk, p['extensionId'], p['nc'], int(p['port'])), p['mac'])
        self.assertEqual(proto3.pair32_proof(pk, p['nc'], p['ns'], int(p['port']), p['pairing']), p['proof'])
        self.assertEqual(proto3.pair_token(pk, p['nc'], p['ns'], int(p['port']), p['pairing']), p['t'])
        self.assertEqual(proto3.derive_k(p['t']).hex(), p['k_hex'])
        self.assertEqual(pair32_body(p['code'], p['extensionId'], p['nc'], port=int(p['port'])), p['request_body'])
        self.assertEqual(set(p['response_body']), {'pairing', 'profile', 'label', 'ns', 'proof'})
        # R4 K2: a 3.3 panel refuses the 3.2 answer (its proof binds neither profile nor label).
        with self.assertRaises(AssertionError):
            pair_cred(p['code'], p['request_body'], p['response_body'], int(p['port']))

    def test_pair32_negatives(self):
        p, n = self.p, self.p['negative']
        pk = bytes.fromhex(p['pk_hex'])
        self.assertEqual(n['mac_pair31'], hm(pk, 'pair|%s|%s' % (p['extensionId'], p['nc'])))
        self.assertEqual(n['mac_pair31'], self.v['pair31']['mac'])   # same inputs as pair31
        self.assertEqual(n['mac_other_port_9999'], hm(pk, 'pair|%s|%s|9999' % (p['extensionId'], p['nc'])))
        self.assertEqual(n['proof_other_port_9999'], hm(pk, 'pair-ok|%s|%s|9999|%s' % (p['nc'], p['ns'], p['pairing'])))
        self.assertEqual(n['proof_unstretched'], hm(p['code'].encode(), p['proof_msg']))
        values = {n['mac_pair31'], n['mac_other_port_9999'], n['proof_other_port_9999'], n['proof_other_pairing'],
                  n['proof_unstretched']}
        self.assertEqual(len(values), 5)
        self.assertFalse(values & {p['mac'], p['proof']})
        self.assertIn('token', n['response_with_token'])
        with self.assertRaises(AssertionError):   # what a 3.2 panel does with it
            pair_cred(p['code'], p['request_body'], n['response_with_token'], int(p['port']))
        # The response carries nothing from which T or K follows without the code.
        for value in p['response_body'].values():
            self.assertNotEqual(value, p['t'])
            self.assertNotEqual(proto3.derive_k(value).hex(), p['k_hex'])

    def test_interface_documents_32(self):
        iface = self.v['interface']
        self.assertIn("'|'+port", iface['pair_request']['body']['mac'])
        self.assertIn('426', iface['pair_request']['protocol31'])
        self.assertIn('update_extension', iface['pair_request']['protocol31'])
        self.assertEqual(set(iface['pair_response_200']) - {'no_token'}, {'pairing', 'profile', 'label', 'ns', 'proof'})
        self.assertIn('LEGACY', self.v['pair31']['_doc'])


class StorePairing32(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = PairingStore(self.tmp.name, lambda: 1000)

    def test_store_keeps_k_only_and_answers_without_token(self):
        code = self.store.create_code('test')
        body = pair_body(code, port=PORT)
        result = self.store.pair(EXT, body['nc'], body['mac'], port=PORT)
        self.assertEqual(set(result), {'pairing', 'profile', 'label', 'ns', 'proof'})
        cred = pair_cred(code, body, result, PORT)
        state = self.store.path.read_text(encoding="utf-8")
        self.assertIn(cred.k.hex(), state)
        self.assertNotIn(cred.token, state)
        self.assertNotIn(result['ns'], state)
        self.assertEqual(self.store.get(result['pairing'])['k'], cred.k)

    def test_31_request_with_live_code_raises_outdated_and_changes_nothing(self):
        code = self.store.create_code('test')
        before = without_seen(self.store)
        body = pair31_body(code)
        with self.assertRaises(PairProtocolOutdated):
            self.store.pair(EXT, body['nc'], body['mac'], port=PORT)
        self.assertEqual(without_seen(self.store), before)   # R4 K2: only its nc was recorded
        self.assertEqual(self.store.pending_profiles(), ['test'])
        # Without a live code a 3.1 request is just a failed attempt.
        other = PairingStore(os.path.join(self.tmp.name, 'other'), lambda: 1000)
        self.assertIsNone(other.pair(EXT, body['nc'], body['mac'], port=PORT))

    def test_port_is_bound_into_the_mac(self):
        code = self.store.create_code('test')
        body = pair_body(code, port=PORT + 1)
        before = without_seen(self.store)
        self.assertIsNone(self.store.pair(EXT, body['nc'], body['mac'], port=PORT))
        self.assertEqual(without_seen(self.store), before)


class PairEndpoint32(BrokerBase):
    def test_answer_has_no_token_and_both_sides_derive_k(self):
        code = self.store.create_code('test')
        body = pair_body(code, port=self.port)
        status, headers, raw = request(self.port, '/v1/pair', body)
        self.assertEqual(status, 200, raw)
        value = json.loads(raw)
        self.assertEqual(set(value), {'pairing', 'profile', 'label', 'ns', 'proof'})
        cred = pair_cred(code, body, value, self.port)
        self.assertNotIn(cred.token.encode(), raw)
        self.assertNotIn(cred.k.hex().encode(), raw)
        self.assertEqual(self.store.get(value['pairing'])['k'], cred.k)
        status, headers, raw = request(self.port, '/v1/status', token=cred)
        self.assertEqual(status, 200, raw)
        self.assertTrue(proof_ok(cred, status, headers, raw))

    def test_request_signed_for_another_port_is_refused_and_changes_nothing(self):
        """R3-02 relay: the panel signed for port Q (a relay's); the relay forwards to the broker on P."""
        code = self.store.create_code('test')
        before = without_seen(self.store)
        relayed = pair_body(code, port=self.port + 1)
        keys = CountingKeys(self)
        status, headers, raw = request(self.port, '/v1/pair', relayed)
        self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))
        self.assertNotIn('X-Sidecar-Proof', headers)
        self.assertEqual(keys.calls, 1)
        self.assertEqual(without_seen(self.store), before)
        self.assertEqual(self.store.pending_profiles(), ['test'])   # the code survives for the real panel
        self.assertEqual(request(self.port, '/v1/pair', pair_body(code, port=self.port))[0], 200)

    def test_captured_request_delivered_by_someone_else_yields_nothing_usable(self):
        """R3-02 store-and-forward on the same port: the deliverer receives the answer but cannot derive K."""
        code = self.store.create_code('test')
        body = pair_body(code, port=self.port)
        status, _, raw = request(self.port, '/v1/pair', body)   # delivered by the listener, not the panel
        self.assertEqual(status, 200)
        value = json.loads(raw)
        stored = self.store.get(value['pairing'])['k']
        for guess in list(value.values()) + [body['mac'], body['nc']]:
            self.assertNotEqual(proto3.derive_k(guess), stored)
            status, _, _ = request(self.port, '/v1/status', token=Cred(guess, value['pairing']))
            self.assertEqual(status, 401)
        self.assertEqual(pair_cred(code, body, value, self.port).k, stored)   # only the code holder can

    def test_protocol31_request_answers_update_extension_and_stores_nothing(self):
        code = self.store.create_code('test')
        before = without_seen(self.store)
        status, headers, raw = request(self.port, '/v1/pair', pair31_body(code))
        self.assertEqual((status, json.loads(raw)), (426, {'error': {'code': 'update_extension'}}))
        self.assertNotIn('X-Sidecar-Proof', headers)
        self.assertEqual(without_seen(self.store), before)
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])
        self.assertEqual(request(self.port, '/v1/pair', pair_body(code, port=self.port))[0], 200)
        # A 3.1 request with no live code is an ordinary failure (nothing about any code is revealed).
        status, _, raw = request(self.port, '/v1/pair', pair31_body(code))
        self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))


# --- B2: rate-limit tokens are spent only by requests that pass the cheap checks --------------------

class PairRateLimit(BrokerBase):
    def setUp(self):
        super().setUp()
        self.t = [0.0]
        self.broker.monotonic = lambda: self.t[0]

    def raw_pair(self, raw, content_type='application/json', origin=ORIGIN):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request('POST', '/v1/pair', raw, {'Origin': origin, 'Content-Type': content_type})
        reply = conn.getresponse()
        result = reply.status, reply.read()
        conn.close()
        return result

    def test_malformed_requests_take_no_token_and_no_key_work(self):
        code = self.store.create_code('test')
        before = self.store.path.read_bytes()
        good = pair_body(code, port=self.port)
        other_id = pair_body(code, OTHER_EXT, port=self.port)
        keys = CountingKeys(self)
        bodies = [
            {'extensionId': EXT, 'nc': good['nc']},                          # no mac
            dict(good, nc='short'),
            dict(good, mac='Z' * 64),
            dict(good, codeId='AB'),
            other_id,                                                         # id differs from the Origin's
            dict(good, label=''),
            dict(good, label='x' * 41),
            dict(good, chromeProfile=5),
            {'code': code, 'extensionId': EXT},
        ]
        answers = [request(self.port, '/v1/pair', body)[0] for body in bodies]
        answers += [self.raw_pair(b'not json')[0], self.raw_pair(b'[]')[0],
                    self.raw_pair(json.dumps(good).encode(), 'text/plain')[0],
                    request(self.port, '/v1/pair', dict(good, label='x' * 5000))[0]]
        answers.append(request(self.port, '/v1/pair', good, origin='chrome-extension://' + OTHER_EXT)[0])
        self.assertEqual(answers, [401] * 9 + [400, 400, 415, 413, 403])
        self.assertEqual(self.broker._pair_buckets, {})   # no token taken
        self.assertEqual(keys.calls, 0)                    # and no PBKDF2 work
        self.assertEqual(self.store.path.read_bytes(), before)
        # The full burst is still there: three well-formed wrong guesses, then the limit.
        wrong = pair_body(code[:10] + ('ZZ' if code[10:] != 'ZZ' else 'YY'), port=self.port)
        self.assertEqual([request(self.port, '/v1/pair', wrong)[0] for _ in range(3)], [401, 401, 401])
        status, headers, raw = request(self.port, '/v1/pair', good)
        self.assertEqual((status, json.loads(raw)), (429, {'error': {'code': 'rate_limited'}}))   # distinct from 401
        self.assertNotIn('X-Sidecar-Proof', headers)
        self.assertEqual(self.store.pending_profiles(), ['test'])   # the code is kept
        self.t[0] += 2.0
        self.assertEqual(request(self.port, '/v1/pair', good)[0], 200)

    def test_flood_of_malformed_posts_cannot_block_pairing(self):
        code = self.store.create_code('test')
        for _ in range(50):
            self.assertEqual(request(self.port, '/v1/pair', {'extensionId': EXT, 'nc': 'x', 'mac': 'y'})[0], 401)
        self.assertEqual(request(self.port, '/v1/pair', pair_body(code, port=self.port))[0], 200)


# --- B4: replay cache partitioned per pairing -------------------------------------------------------

class ReplayPartitions(BrokerBase):
    def test_one_pairing_cannot_fill_or_flush_another(self):
        a, b = self.pair(label='A'), self.pair(label='B')
        ts, kept = int(time.time() * 1000), proto3.new_nonce()
        self.assertEqual(request(self.port, '/v1/status', token=b, ts=ts, nonce=kept)[0], 200)
        now = int(time.time() * 1000)
        for i in range(broker_module.NONCE_CACHE):   # A's own traffic fills A's partition
            self.assertEqual(self.broker.remember_nonce(a.pairing_id, 'n%d' % i, now), 'ok')
        self.assertEqual(self.broker.remember_nonce(a.pairing_id, 'n0', now), 'replayed')
        status, headers, raw = request(self.port, '/v1/status', token=b)
        self.assertEqual(status, 200, raw)                       # was 401 replayed (R2-13 / R3-07)
        self.assertTrue(proof_ok(b, status, headers, raw))
        status, _, raw = request(self.port, '/v1/status', token=b, ts=ts, nonce=kept)
        self.assertEqual((status, json.loads(raw)['error']['code']), (401, 'replayed'))   # B's nonce not flushed
        status, headers, raw = request(self.port, '/v1/status', token=a)
        self.assertEqual((status, json.loads(raw)), (503, {'error': {'code': 'busy'}}))  # A: retry, not "not yours"
        self.assertEqual(len(self.broker._nonces[a.pairing_id][1]), broker_module.NONCE_CACHE)

    def test_partitions_of_quiet_pairings_are_dropped(self):
        cred = self.pair()
        now = int(time.time() * 1000)
        with self.broker._lock:
            self.broker._nonces['gone-pairing-id-xxxxx'] = [now - 1, {'n': now - 1}]
        self.assertEqual(request(self.port, '/v1/status', token=cred)[0], 200)
        self.assertEqual(set(self.broker._nonces), {cred.pairing_id})


# --- B1: old-location migration only after the privacy checks ---------------------------------------

def legacy_value(n=3):
    return json.dumps({'version': 2, 'pairings': [{'label': 'Planted %d' % i, 'tokenHash': 'a' * 64,
                                                   'extensionId': 'c' * 32, 'createdAt': 1, 'profile': 'x'}
                                                  for i in range(n)]})


@unittest.skipIf(os.name == 'nt', 'POSIX permissions')
class LegacyMigrationPosix(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = PairingStore(self.root / 'sidecar-chrome', root=self.root)
        self.store.create_code('default')      # the private store exists
        self.legacy = self.root / 'profiles' / 'moderation' / 'sidecar-chrome'

    def plant(self, dir_mode=0o700, file_mode=0o600, key_mode=0o600):
        self.legacy.mkdir(parents=True, exist_ok=True)
        os.chmod(self.legacy, dir_mode)
        for name, mode, text in (('pairing.json', file_mode, legacy_value()), ('command.key', key_mode, 'stale')):
            path = self.legacy / name
            path.write_text(text, encoding="utf-8")
            os.chmod(path, mode)

    def assert_ignored(self, where=None):
        where = where or self.legacy
        before, state = tree(where), self.store.path.read_bytes()
        with self.assertLogs(pairing_module.log, 'WARNING') as logs:
            self.assertFalse(self.store.migrate(self.legacy, 'moderation', self.root))
        self.assertEqual(logs.output, ['WARNING:%s:%s' % (pairing_module.log.name, pairing_module.LEGACY_IGNORED)])
        self.assertEqual(tree(where), before)                     # nothing read-and-deleted, nothing re-permissioned
        self.assertEqual(self.store.path.read_bytes(), state)     # nothing imported
        self.assertEqual(self.store.legacy_entries(), [])

    def test_private_folder_is_migrated(self):   # positive control
        self.plant()
        self.assertTrue(self.store.migrate(self.legacy, 'moderation', self.root))
        self.assertEqual(len(self.store.legacy_entries()), 3)
        self.assertEqual(os.listdir(self.legacy), [])

    def test_group_readable_file_is_ignored(self):
        self.plant(file_mode=0o644)
        self.assert_ignored()

    def test_other_files_must_be_private_too(self):
        self.plant(key_mode=0o666)
        self.assert_ignored()

    def test_open_folder_is_ignored(self):
        self.plant(dir_mode=0o755)
        self.assert_ignored()

    def test_writable_parent_is_ignored(self):
        self.plant()
        os.chmod(self.legacy.parent, 0o777)
        self.addCleanup(os.chmod, self.legacy.parent, 0o755)
        self.assert_ignored()

    def test_linked_folder_is_ignored_and_its_target_kept(self):
        target = self.root / 'elsewhere'
        target.mkdir(mode=0o700)
        for name in ('pairing.json', 'command.key'):
            (target / name).write_text(legacy_value() if name == 'pairing.json' else 'k', encoding="utf-8")
            os.chmod(target / name, 0o600)
        self.legacy.parent.mkdir(parents=True)
        os.symlink(target, self.legacy)
        self.assert_ignored(target)
        self.assertTrue((target / 'pairing.json').exists() and (target / 'command.key').exists())

    def test_linked_file_is_ignored(self):
        self.plant()
        outside = self.root / 'outside.json'
        outside.write_text(legacy_value(), encoding="utf-8")
        os.chmod(outside, 0o600)
        (self.legacy / 'pairing.json').unlink()
        os.symlink(outside, self.legacy / 'pairing.json')
        self.assert_ignored()
        self.assertTrue(outside.exists())

    def test_folder_outside_the_root_is_ignored(self):
        with tempfile.TemporaryDirectory() as other:
            self.legacy = Path(other) / 'sidecar-chrome'
            self.plant()
            self.assert_ignored()


class LegacyMigrationWindowsMocked(unittest.TestCase):
    """R3-03: on Windows the old folder lies in the Hermes home, which other principals may modify."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / 'hermes'
        self.legacy = self.root / 'profiles' / 'moderation' / 'sidecar-chrome'
        self.legacy.mkdir(parents=True)
        for name, text in (('pairing.json', legacy_value()), ('command.key', 'stale')):
            (self.legacy / name).write_text(text, encoding="utf-8")
        self.anchor = self.tmp / 'lad'
        self.anchor.mkdir()
        self.store_dir = self.anchor / 'Atlas Omnia' / 'Sidecar for Chrome' / 'rootid'

    def migrate(self, security):
        store = PairingStore(self.store_dir, root=self.anchor)
        run_windows(security, lambda: store.create_code('default'))
        state = (self.store_dir / 'pairing.json').read_bytes()
        result = run_windows(security, lambda: store.migrate(self.legacy, 'moderation', self.root))
        return store, result, state

    def test_planted_files_in_a_widened_hermes_home_are_ignored(self):
        before = tree(self.root)
        with self.assertLogs(pairing_module.log, 'WARNING'):
            store, result, state = self.migrate(Applying({'hermes': WIDENED_HERMES_HOME}))
        self.assertFalse(result)
        self.assertEqual(tree(self.root), before)   # the planted files are neither read-and-deleted nor touched
        self.assertEqual((self.store_dir / 'pairing.json').read_bytes(), state)

    def test_planted_file_with_foreign_access_is_ignored(self):
        before = tree(self.root)
        with self.assertLogs(pairing_module.log, 'WARNING'):   # any one file not private: the folder is ignored
            _, result, state = self.migrate(Applying({'command.key': FOREIGN_MODIFY}))
        self.assertFalse(result)
        self.assertEqual(tree(self.root), before)

    def test_folder_with_foreign_access_is_ignored(self):
        before = tree(self.root)
        with self.assertLogs(pairing_module.log, 'WARNING'):
            _, result, _ = self.migrate(Applying({'sidecar-chrome': FOREIGN_MODIFY}))
        self.assertFalse(result)
        self.assertEqual(tree(self.root), before)

    def test_private_folder_is_migrated(self):   # positive control (every ACL read back private)
        store, result, _ = self.migrate(Applying())
        self.assertTrue(result)
        self.assertEqual(len(run_windows(Applying(), store.legacy_entries)), 3)
        self.assertEqual(os.listdir(self.legacy), [])


# --- B3: Windows root id from the folder's identity -------------------------------------------------

class FakeKernel32:
    def __init__(self, final='\\\\?\\C:\\Users\\Alex\\AppData\\Local\\hermes', serial=0x1234ABCD,
                 index=(7 << 32) | 42, handle=99, final_size=None, info_ok=True):
        self.final, self.serial, self.index, self.handle = final, serial, index, handle
        self.final_size, self.info_ok, self.calls = final_size, info_ok, []

    def CreateFileW(self, path, access, share, attributes, disposition, flags, template):
        self.calls.append(('open', path, access, share, disposition, flags))
        return self.handle

    def GetFinalPathNameByHandleW(self, handle, buffer, size, flags):
        self.calls.append(('final', handle, size, flags))
        buffer.value = self.final
        return len(self.final) if self.final_size is None else self.final_size

    def GetFileInformationByHandle(self, handle, info):
        self.calls.append(('info', handle))
        info.contents.dwVolumeSerialNumber = self.serial
        info.contents.nFileIndexHigh, info.contents.nFileIndexLow = self.index >> 32, self.index & 0xFFFFFFFF
        return 1 if self.info_ok else 0

    def CloseHandle(self, handle):
        self.calls.append(('close', handle))
        return 1


class RootIdentity(unittest.TestCase):
    def test_identity_through_a_read_only_handle(self):
        k = FakeKernel32()
        self.assertEqual(location_module.windows_folder_identity('C:\\x', k), (k.final, k.serial, k.index))
        opened = k.calls[0]
        self.assertEqual(opened[2], 0x80)                    # FILE_READ_ATTRIBUTES only: nothing can change
        self.assertEqual(opened[4], 3)                       # OPEN_EXISTING: never creates
        self.assertTrue(opened[5] & 0x02000000)              # BACKUP_SEMANTICS (a directory handle)
        self.assertFalse(opened[5] & 0x00200000)             # NOT OPEN_REPARSE_POINT: a junction resolves to its target
        self.assertEqual(k.calls[1][3], 0)                   # FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
        self.assertEqual(k.calls[-1], ('close', 99))

    def test_identity_failures_raise_and_close(self):
        for kernel, closed in ((FakeKernel32(handle=-1), False), (FakeKernel32(handle=ctypes.c_void_p(-1).value), False),
                               (FakeKernel32(final_size=0), True), (FakeKernel32(final_size=40000), True),
                               (FakeKernel32(info_ok=False), True)):
            with self.subTest(kernel=kernel.calls), self.assertRaises(OSError):
                location_module.windows_folder_identity('C:\\x', kernel)
            self.assertEqual(kernel.calls[-1][0] == 'close', closed)

    def test_aliases_of_one_folder_share_an_id_and_folders_never_collide(self):
        real = ('\\\\?\\C:\\Users\\Alex\\AppData\\Local\\hermes', 0x1234ABCD, (7 << 32) | 42)
        # 8.3 name, junction, subst drive, \\?\ spelling, case: the OS resolves each to the same final path
        # and file id; the root id is computed from those, never from the spelling given.
        spellings = ['C:\\Users\\ALEX~1\\AppData\\Local\\hermes', 'D:\\junction-to-hermes', 'S:\\',
                     '\\\\?\\C:\\Users\\Alex\\AppData\\Local\\hermes', 'c:\\USERS\\alex\\appdata\\local\\HERMES']
        ids = {location_module.root_id(s, True, identify=lambda _: real) for s in spellings}
        self.assertEqual(len(ids), 1)
        same_text = location_module.root_id('x', True, identify=lambda _: ('C:\\Users\\Alex\\AppData\\Local\\hermes',) + real[1:])
        self.assertEqual(ids, {same_text})                    # the \\?\ prefix and case are canonical
        unc = location_module.root_id('x', True, identify=lambda _: ('\\\\?\\UNC\\srv\\share\\hermes',) + real[1:])
        self.assertEqual(unc, location_module.root_id('x', True, identify=lambda _: ('\\\\srv\\share\\hermes',) + real[1:]))
        others = {location_module.root_id('x', True, identify=lambda _: v) for v in (
            (real[0], real[1], real[2] + 1),                  # another folder at the same path (recreated)
            (real[0], real[1] + 1, real[2]),                  # another volume
            (real[0] + '2', real[1], real[2]))}
        self.assertEqual(len(others), 3)
        self.assertFalse(others & ids)
        expected = hashlib.sha256(b'win|c:\\users\\alex\\appdata\\local\\hermes|1234abcd|000000070000002a').hexdigest()[:16]
        self.assertEqual(ids, {expected})

    def test_state_location_uses_the_identity(self):
        with mock.patch.object(location_module, 'windows_folder_identity', lambda p: ('C:\\h', 1, 2)), \
                mock.patch.object(location_module.os, 'name', 'nt'):
            a = location_module.root_id('C:\\H', True)
            b = location_module.root_id('\\\\?\\c:\\h', True)
        self.assertEqual(a, b)

    @unittest.skipIf(os.name == 'nt', 'POSIX identity')
    def test_posix_identity_is_realpath_and_inode(self):
        with tempfile.TemporaryDirectory() as tmp:
            one, two = Path(tmp) / 'one', Path(tmp) / 'two'
            one.mkdir()
            two.mkdir()
            os.symlink(one, Path(tmp) / 'link')
            self.assertEqual(location_module.root_id(Path(tmp) / 'link', False), location_module.root_id(one, False))
            self.assertEqual(location_module.root_id(str(one) + '/./', False), location_module.root_id(one, False))
            self.assertNotEqual(location_module.root_id(two, False), location_module.root_id(one, False))
            st = os.stat(one)
            expected = 'posix|%s|%d|%d' % (os.path.realpath(one), st.st_dev, st.st_ino)
            self.assertEqual(location_module.root_id(one, False), hashlib.sha256(expected.encode()).hexdigest()[:16])


@unittest.skipUnless(os.name == 'nt', 'real Windows folder identity')
class RootIdentityRealWindows(unittest.TestCase):
    def test_spellings_of_one_folder_give_one_id(self):
        import _winapi
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / 'Hermes Root'
            folder.mkdir()
            other = Path(tmp) / 'other'
            other.mkdir()
            junction = Path(tmp) / 'junction'
            _winapi.CreateJunction(str(folder), str(junction))
            spellings = [str(folder), str(folder).upper(), str(folder).lower(), '\\\\?\\' + str(folder),
                         str(folder) + '\\.', str(junction)]
            buffer = ctypes.create_unicode_buffer(32768)
            if ctypes.windll.kernel32.GetShortPathNameW(str(folder), buffer, 32768) and buffer.value != str(folder):
                spellings.append(buffer.value)   # 8.3 name, when the volume has them
            ids = {location_module.root_id(s, True) for s in spellings}
            self.assertEqual(len(ids), 1, spellings)
            self.assertNotEqual(location_module.root_id(other, True), ids.pop())


# --- B5: injective profile slugs, and the guarded move from the old slug ---------------------------

class ProfileSlugs(unittest.TestCase):
    NAMES = ['Work', 'work', 'WORK', 'work-104ab921', 'work.x', 'work_x', 'work-x', 'Work.X', 'con', 'CON', 'a.', 'a_']

    def test_names_differing_in_case_or_punctuation_get_distinct_folders(self):
        slugs = [location_module.profile_slug(n) for n in self.NAMES]
        self.assertEqual(len({s.lower() for s in slugs}), len(self.NAMES))   # Windows names ignore case
        for name, slug in zip(self.NAMES, slugs):   # R4 K1: the full sha256 (was 8 hex in round 3)
            self.assertRegex(slug, r'^[a-z0-9_][a-z0-9_-]{0,39}-[0-9a-f]{64}$')
            self.assertEqual(slug[-64:], hashlib.sha256(name.encode()).hexdigest())
        # RR3-02's counterexample is now two folders.
        self.assertNotEqual(location_module.profile_slug('Work'), location_module.profile_slug('work-104ab921'))
        with tempfile.TemporaryDirectory() as tmp:
            dirs = set()
            for name in self.NAMES:
                loc = location_module.state_location(Path(tmp) / name, Path(tmp), name, windows=True,
                                                     local_appdata_dir=Path(tmp) / 'lad')
                dirs.add(str(loc.key_dir).lower())
                dirs.add(str(loc.screenshots_dir).lower())
            self.assertEqual(len(dirs), 2 * len(self.NAMES))


class OldProfileFolder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / 'hermes'
        self.root.mkdir()
        self.anchor = self.tmp / 'lad'
        self.anchor.mkdir()

    def location(self, profile):
        return location_module.state_location(self.root / 'profiles' / profile, self.root, profile, windows=True,
                                              local_appdata_dir=self.anchor)

    def plant_old(self, security, loc, shots=('a' * 32 + '.png',), extra=('notes.txt',)):
        old = loc.base / 'profiles' / location_module.legacy_profile_slug(loc.profile)
        run_windows(security, lambda: write_private(old / ('command-' + loc.profile + '.key'), '{}', loc.anchor))
        for name in shots + extra:
            run_windows(security, lambda: write_private(old / 'screenshots' / name, b'\x89PNG', loc.anchor))
        return old

    def test_private_old_folder_moves_into_the_new_one(self):
        security = Applying()
        loc = self.location('moderation')
        old = self.plant_old(security, loc, extra=())
        self.assertNotEqual(old, loc.key_dir)
        self.assertEqual(run_windows(security, lambda: location_module.adopt_old_profile_dir(loc)), 'moved')
        self.assertTrue((loc.screenshots_dir / ('a' * 32 + '.png')).is_file())
        self.assertFalse(old.exists())
        self.assertEqual(run_windows(security, lambda: location_module.adopt_old_profile_dir(loc)), 'none')

    def test_files_sidecar_did_not_name_stay(self):
        security = Applying()
        loc = self.location('moderation')
        old = self.plant_old(security, loc)
        self.assertEqual(run_windows(security, lambda: location_module.adopt_old_profile_dir(loc)), 'moved')
        self.assertTrue((old / 'screenshots' / 'notes.txt').is_file())
        self.assertFalse((old / 'command-moderation.key').exists())

    def test_old_folder_that_is_not_private_is_left_as_found(self):
        loc = self.location('moderation')
        old = self.plant_old(Applying(), loc)
        before = tree(loc.base)
        for acls in ({'moderation': FOREIGN_MODIFY}, {'screenshots': FOREIGN_MODIFY},
                     {'a' * 32 + '.png': FOREIGN_MODIFY}, {'command-moderation.key': FOREIGN_MODIFY}):
            with self.subTest(acls=acls), self.assertLogs(location_module.log, 'WARNING'):
                self.assertEqual(run_windows(Applying(acls), lambda: location_module.adopt_old_profile_dir(loc)),
                                 'ignored')
            self.assertEqual(tree(loc.base), before)
        self.assertTrue(old.exists())

    def test_old_name_that_is_another_profiles_round3_folder_is_taken_only_by_its_key_owner(self):
        """R4 K1: the pre-R3 folder of profile 'work-104ab921' is also the round-3 folder of 'Work'. Which
        profile may empty it is decided by the name it holds (its command key), never by its folder name."""
        security = Applying()
        work = self.location('Work')
        loc = self.location('work-' + hashlib.sha256(b'Work').hexdigest()[:8])
        self.assertEqual(location_module.legacy_profile_slug(loc.profile), location_module.round3_profile_slug('Work'))
        old = self.plant_old(security, loc, extra=())          # holds command-work-104ab921.key
        before = tree(loc.base)
        with self.assertLogs(location_module.log, 'WARNING'):
            self.assertEqual(run_windows(security, lambda: location_module.adopt_old_profile_dir(work)), 'ignored')
        self.assertEqual(tree(loc.base), before)               # "Work" takes nothing from it
        self.assertEqual(run_windows(security, lambda: location_module.adopt_old_profile_dir(loc)), 'moved')
        self.assertTrue((loc.screenshots_dir / ('a' * 32 + '.png')).is_file())
        self.assertFalse(old.exists())

    def test_posix_has_nothing_to_move(self):
        loc = location_module.state_location(self.root / 'profiles' / 'w', self.root, 'w', windows=False)
        self.assertEqual(location_module.adopt_old_profile_dir(loc), 'none')


if __name__ == '__main__':
    unittest.main()
