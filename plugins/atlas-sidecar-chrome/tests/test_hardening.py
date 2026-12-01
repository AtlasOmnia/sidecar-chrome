# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Hardening: command-endpoint challenge, screenshot retention, clearer gate codes, Windows ACLs."""
import base64
import ctypes
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from unittest import mock

from .helpers import EXT, plugin, request
from .test_integration import BrokerBase
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import pairing as pairing_module

# Protocol-2 command-key challenge tests moved to test_security_r1.py (A5: per-profile keys, same-connection challenge).


class ClearerGateCodes(BrokerBase):
    def test_new_codes_keep_fixed_messages(self):
        token = self.pair()
        # R23 adds the rich-text typing refusals target_ambiguous, target_not_editable and editor_rejected_text.
        expected_codes = ('target_changed', 'busy', 'forbidden', 'close_not_completed', 'not_dispatched', 'user_window_close', 'target_not_found',
                          'target_ambiguous', 'target_not_editable', 'editor_rejected_text')
        codes = iter(expected_codes)
        self.connect(token, answer=lambda m: {'ok': False, 'error': {'code': next(codes), 'message': 'page secret text'}})
        for expected in expected_codes:
            with self.subTest(code=expected):
                result = self.broker.command('chrome.tabs.list', {}, profile='test')
                self.assertEqual(result['error']['code'], expected)
                self.assertEqual(result['error']['message'], broker_module.ERROR_MESSAGES[expected])
                self.assertNotIn('page secret text', result['error']['message'])

    def test_full_command_queue_is_busy(self):
        token = self.pair()
        self.connect(token, answer=lambda m: None)
        with self.broker._lock:
            self.broker._pending.update({str(n): object() for n in range(64)})
        try:
            self.assertEqual(self.broker.command('chrome.tabs.list', {}, profile='test')['error']['code'], 'busy')
        finally:
            with self.broker._lock:
                self.broker._pending.clear()


PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 16


class ScreenshotRetention(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / 'screenshots'
        self.dir.mkdir()

    def shot(self, age, name=None):
        path = self.dir / (name or os.urandom(16).hex() + '.png')
        path.write_bytes(PNG)
        stamp = time.time() - age
        os.utime(path, (stamp, stamp))
        return path

    def test_keeps_twenty_newest_and_nothing_older_than_a_day(self):
        recent = [self.shot(60 * i) for i in range(1, 26)]           # 25 within the last day
        old = [self.shot(24 * 3600 + 60), self.shot(3 * 24 * 3600)]  # past retention
        foreign = [self.dir / 'notes.txt', self.dir / 'holiday.png']
        for path in foreign:
            path.write_bytes(b'user file')
            os.utime(path, (0, 0))
        plugin._prune_screenshots(self.dir)
        left = {p.name for p in self.dir.iterdir()}
        self.assertEqual(left, {p.name for p in recent[:20]} | {p.name for p in foreign})
        self.assertTrue(all(not p.exists() for p in old))

    def test_saving_prunes_and_never_removes_the_new_file(self):
        for i in range(30):
            self.shot(10 + i)
        stale = self.shot(2 * 24 * 3600)
        future = [self.shot(-3600) for _ in range(25)]  # clock skew: newer than the new file
        url = 'data:image/png;base64,' + base64.b64encode(PNG).decode()
        result = plugin._screenshot({'ok': True, 'data': {'dataUrl': url}}, self.dir)
        path = Path(json.loads(result['text_summary'])['path'])
        self.assertTrue(path.exists())
        names = [p.name for p in self.dir.iterdir()]
        self.assertEqual(len(names), 20)
        self.assertFalse(stale.exists())
        self.assertEqual(sum(p.exists() for p in future), 19)


class _Fn:
    def __init__(self, impl):
        self.impl, self.calls = impl, []

    def __call__(self, *args):
        self.calls.append(args)
        return self.impl(*args)


class FakeWindows:
    """advapi32/kernel32 doubles: record the Win32 call sequence; ctypes byref objects are filled in."""
    SID = 'S-1-5-21-1004336348-1177238915-682003330-1001'

    def __init__(self, set_status=0, convert_ok=1, token_ok=1, sid=SID):
        self.freed = []
        self.advapi32 = type('advapi32', (), {})()
        self.kernel32 = type('kernel32', (), {})()

        def open_token(process, access, token):
            token._obj.value = 77
            return token_ok

        def token_info(token, cls, buffer, size, needed):
            if buffer is None:
                needed._obj.value = 44
                return 0
            ctypes.c_void_p.from_buffer(buffer).value = 0x1234
            return 1

        def sid_string(sid, text):
            assert sid == 0x1234
            text._obj.value = sid_value
            return 1

        def convert(sddl, revision, descriptor, size):
            descriptor._obj.value = 0x5000
            return convert_ok

        def get_dacl(descriptor, present, dacl, defaulted):
            present._obj.value = 1
            dacl._obj.value = 0x6000
            return 1

        def get_owner(descriptor, owner, defaulted):
            owner._obj.value = 0x7000
            return 1

        statuses = list(set_status) if isinstance(set_status, (list, tuple)) else [set_status]

        sid_value = sid
        for name, impl in [('OpenProcessToken', open_token), ('GetTokenInformation', token_info),
                           ('ConvertSidToStringSidW', sid_string),
                           ('ConvertStringSecurityDescriptorToSecurityDescriptorW', convert),
                           ('GetSecurityDescriptorDacl', get_dacl), ('GetSecurityDescriptorOwner', get_owner),
                           ('SetNamedSecurityInfoW', lambda *args: statuses.pop(0) if len(statuses) > 1 else statuses[0])]:
            setattr(self.advapi32, name, _Fn(impl))
        for name, impl in [('GetCurrentProcess', lambda: -1), ('CloseHandle', lambda handle: 1),
                           ('LocalFree', lambda pointer: self.freed.append(getattr(pointer, 'value', pointer)))]:
            setattr(self.kernel32, name, _Fn(impl))

    def security(self):
        return pairing_module._WindowsSecurity(self.advapi32, self.kernel32)


class WindowsPermissions(unittest.TestCase):
    SID = FakeWindows.SID

    def test_sddl_is_user_owned_protected_user_system_admins_and_inheritable_only_on_directories(self):
        self.assertEqual(pairing_module.private_sddl(self.SID, False),
                         f'O:{self.SID}D:P(A;;FA;;;{self.SID})(A;;FA;;;SY)(A;;FA;;;BA)')
        self.assertEqual(pairing_module.private_sddl(self.SID, True),
                         f'O:{self.SID}D:P(A;OICI;FA;;;{self.SID})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        for bad in ('OW', 'WD', '', None, self.SID + ')(A;;FA;;;WD', 'S-1-'):
            with self.subTest(sid=bad), self.assertRaises(ValueError):
                pairing_module.private_sddl(bad, False)

    def test_ctypes_call_sequence(self):
        fake = FakeWindows()
        security = fake.security()
        self.assertEqual(security.sid, self.SID)
        self.assertEqual(fake.kernel32.CloseHandle.calls[-1][0].value, 77)  # token handle closed
        sddl = pairing_module.private_sddl(security.sid, True)
        self.assertTrue(security.apply(r'C:\Users\u\.hermes\sidecar-chrome', sddl))
        convert = fake.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.calls[-1]
        self.assertEqual((convert[0], convert[1], convert[3]), (sddl, 1, None))
        # One call: owner = the token user (an elevated creator would otherwise leave Administrators as
        # owner) and the protected DACL; 0x80000005 = PROTECTED_DACL | DACL | OWNER security information.
        self.assertEqual(len(fake.advapi32.SetNamedSecurityInfoW.calls), 1)
        path, object_type, info, owner, group, dacl, sacl = fake.advapi32.SetNamedSecurityInfoW.calls[-1]
        self.assertEqual((path, object_type, info, group, sacl),
                         (r'C:\Users\u\.hermes\sidecar-chrome', 1, 0x80000005, None, None))
        self.assertEqual((owner.value, dacl.value), (0x7000, 0x6000))
        self.assertIn(0x5000, fake.freed)  # security descriptor released
        self.assertEqual(len(fake.freed), 2)  # ... and the SID string

    def test_refused_owner_change_still_applies_the_private_dacl(self):
        fake = FakeWindows(set_status=[1307, 0])  # ERROR_INVALID_OWNER, then success without the owner
        self.assertTrue(fake.security().apply('x', pairing_module.private_sddl(self.SID, False)))
        first, second = fake.advapi32.SetNamedSecurityInfoW.calls
        self.assertEqual((first[2], second[2]), (0x80000005, 0x80000004))
        self.assertIsNone(second[3])
        self.assertEqual(second[5].value, 0x6000)

    def test_ctypes_failures_report_false_or_raise(self):
        fake = FakeWindows(set_status=5)  # ERROR_ACCESS_DENIED
        self.assertFalse(fake.security().apply('x', pairing_module.private_sddl(self.SID, False)))
        self.assertIn(0x5000, fake.freed)
        fake = FakeWindows(convert_ok=0)
        self.assertFalse(fake.security().apply('x', pairing_module.private_sddl(self.SID, False)))
        self.assertEqual(fake.advapi32.SetNamedSecurityInfoW.calls, [])
        with self.assertRaises(OSError):
            FakeWindows(token_ok=0).security()
        with self.assertRaises(OSError):
            FakeWindows(sid='not-a-sid').security()

    def test_private_permissions_apply_and_read_back_fail_closed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        file = directory / 'pairing.json'
        file.write_text('{}', encoding="utf-8")
        applied = []
        sid = self.SID

        class Security:
            def __init__(self):
                self.sid = sid

            def apply(self, path, sddl):
                applied.append((str(path), sddl))
                return ok[0]

            def read(self, path):
                return pairing_module.private_sddl(sid, Path(path).is_dir()) if readback[0] else 'O:BAD:P'

        ok, readback = [True], [True]
        with mock.patch.object(pairing_module, '_WINDOWS', True), \
                mock.patch.object(pairing_module, '_windows_security', Security), \
                mock.patch.object(pairing_module.os, 'chmod', side_effect=AssertionError('chmod on Windows')):
            self.assertTrue(pairing_module.private_permissions(directory))
            self.assertTrue(pairing_module.private_permissions(file))
            self.assertEqual(applied, [(str(directory), pairing_module.private_sddl(self.SID, True)),
                                       (str(file), pairing_module.private_sddl(self.SID, False))])
            ok[0] = False
            with self.assertRaises(pairing_module.StateNotPrivate) as error:
                pairing_module.private_permissions(file)
            self.assertNotIn(str(file), error.exception.reason)
            ok[0], readback[0] = True, False
            with self.assertRaises(pairing_module.StateNotPrivate):
                pairing_module.private_permissions(file)

    def test_unavailable_api_is_best_effort(self):
        def broken():
            raise AttributeError('function not found')
        self.assertFalse(pairing_module._windows_private('x', False, broken))

        class Raises:
            sid = self.SID

            def apply(self, path, sddl):
                raise ctypes.ArgumentError('bad')
        self.assertFalse(pairing_module._windows_private('x', False, Raises))
        # Not Windows: the real constructor fails without WinDLL and is caught.
        if os.name != 'nt':
            self.assertFalse(pairing_module._windows_private('x', False, pairing_module._WindowsSecurity))

    def test_atomic_write_and_pairing_use_private_permissions_on_windows(self):
        """R2 F1: the state dir and the (non-secret) lock file get the applied+read-back ACL; secret files are
        created with the private descriptor and only read back, never tightened afterwards."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        seen, created = [], []
        sid = self.SID

        class Security:
            def __init__(self):
                self.sid = sid

            def read(self, path):
                return pairing_module.private_sddl(sid, Path(path).is_dir())

            def create_directory(self, path, sddl):
                os.mkdir(path)
                return True

            def create_file(self, path, sddl):
                created.append((Path(path).name, sddl))
                return os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        with mock.patch.object(pairing_module, '_WINDOWS', True), \
                mock.patch.object(pairing_module, '_windows_security', Security), \
                mock.patch.object(pairing_module, 'private_permissions', side_effect=lambda p: seen.append(Path(p).name) or True):
            pairing_module.PairingStore(Path(tmp.name) / 'sidecar-chrome').create_code('test')
        self.assertIn('sidecar-chrome', seen)
        self.assertIn('.pairing.lock', seen)
        self.assertFalse(any(name.startswith('.pairing.json') or name == 'pairing.json' for name in seen))
        self.assertEqual(len(created), 1)
        self.assertTrue(created[0][0].startswith('.pairing.json.'))
        self.assertEqual(created[0][1], pairing_module.private_sddl(sid, False))

    def test_read_back_call_sequence(self):
        fake = FakeWindows()
        calls = []

        def get_named(path, kind, info, owner, group, dacl, sacl, descriptor):
            calls.append(('get', path, kind, info))
            descriptor._obj.value = 0x8000
            return 0

        def to_string(descriptor, revision, info, text, size):
            calls.append(('string', descriptor, revision, info))
            text._obj.value = 'O:X'
            return 1
        fake.advapi32.GetNamedSecurityInfoW = get_named
        fake.advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW = to_string
        security = fake.security()
        self.assertEqual(security.read('C:\\x'), 'O:X')
        self.assertEqual(calls[0], ('get', 'C:\\x', 1, 5))
        self.assertEqual(calls[1][2:], (1, 5))
        self.assertIn(0x8000, fake.freed)


class ManifestMinimum(unittest.TestCase):
    def test_requires_hermes_matches_catalog_and_fence_needs(self):
        root = Path(plugin.__file__).parent
        spec = re.search(r'^requires_hermes: "(.+)"$', (root / 'plugin.yaml').read_text(encoding="utf-8"), re.M).group(1)
        catalog = (root.parents[1] / 'catalog' / 'atlas-sidecar-chrome.yaml').read_text(encoding="utf-8")
        self.assertEqual(spec, '>=0.23.1')  # first release passing conversation_id to pre_tool_call
        self.assertIn(f'requires_hermes: "{spec}"', catalog)

    def test_catalog_matches_plugin_yaml_and_the_registered_tools(self):
        # 0.4.6.1: the catalog entry declares the version, tools and hooks the plugin actually has.
        root = Path(plugin.__file__).parent
        manifest = (root / 'plugin.yaml').read_text(encoding="utf-8")
        catalog = (root.parents[1] / 'catalog' / 'atlas-sidecar-chrome.yaml').read_text(encoding="utf-8")
        version = re.search(r'^version: (\S+)$', manifest, re.M).group(1)
        self.assertIn(f'version: "{version}"', catalog)
        registered = [tool['name'] for tool in plugin.TOOLS] + [plugin.cron_support.READY_SCHEMA['name']]
        self.assertEqual(sorted(re.findall(r'^  - (chrome_\w+)$', manifest, re.M)), sorted(registered))
        self.assertEqual(sorted(re.findall(r'^    - (chrome_\w+)$', catalog, re.M)), sorted(registered))
        hooks = re.search(r'^provides_hooks: (\[.*\])$', manifest, re.M).group(1)
        self.assertIn(f'provides_hooks: {hooks}', catalog)
        self.assertNotIn('DRAFT', catalog)
        self.assertIn('%d native Chrome tools' % len(registered), manifest)


if __name__ == '__main__':
    unittest.main()
