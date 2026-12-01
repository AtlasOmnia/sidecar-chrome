# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R27 (plugin 0.2.1): fixes from the 0.2.1/0.2.0 security review.

F2: ``upload_dirs`` never names the user's home, the Hermes home or root, a parent of them, or a filesystem root,
and the broker tells the extension which folder set is configured (count + digest) so a change turns
"Unattended uploads" off. F3: the pending cap and an upload slot are taken before a file is read. F7: upload
names with control/bidi/format characters are refused. F8: the script CLI prints JSON errors, never tracebacks.
"""
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from .helpers import plugin
from . import test_scripts_uploads as r25
from .test_integration import BrokerBase
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import client as script_client
from sidecar_chrome_test_plugin import uploads

POSIX = os.name != 'nt'


class ProtectedFolders(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.user = Path(self.tmp.name) / 'Users' / 'person'
        self.root = self.user / '.hermes'
        self.home = self.root / 'profiles' / 'social'
        self.pictures = self.user / 'Pictures'
        for path in (self.home, self.pictures):
            path.mkdir(parents=True)
        self.protected = (self.user, self.home, self.root)

    def test_home_hermes_home_root_and_their_parents_are_refused(self):
        for entry in (self.user, self.home, self.root, self.user.parent, Path(self.tmp.name), self.root / 'profiles',
                      str(self.user) + '/', str(self.home) + '/./'):
            self.assertEqual(uploads.upload_dirs([str(entry)], protected=self.protected), (), entry)
        self.assertEqual(uploads.upload_dirs(['/'], protected=self.protected), ())
        # A folder below the user's home that holds none of them is fine.
        self.assertEqual(uploads.upload_dirs([str(self.pictures)], protected=self.protected), (str(self.pictures),))
        self.assertEqual(uploads.upload_dirs([str(self.home / 'uploads')], protected=self.protected), (str(self.home / 'uploads'),),
                         'a folder below a protected one holds none of them')
        self.assertEqual(uploads.invalid_upload_dirs([str(self.user), str(self.pictures)], protected=self.protected), 1)

    @unittest.skipUnless(POSIX, 'symlinks')
    def test_a_link_to_a_protected_folder_is_refused_too(self):
        link = Path(self.tmp.name) / 'innocent'
        link.symlink_to(self.user, target_is_directory=True)
        self.assertEqual(uploads.upload_dirs([str(link)], protected=self.protected), ())

    def test_reasons_for_doctor(self):
        checked = uploads.check_upload_dirs([str(self.user), 'relative', str(self.pictures)], protected=self.protected)
        self.assertEqual(checked['dirs'], (str(self.pictures),))
        self.assertEqual(sorted(checked['refused'].values()), ['not_absolute', 'protected'])

    def test_plugin_setting_protects_the_real_home_and_hermes_home(self):
        class Ctx:
            def __init__(self, value):
                self.value = value

            def get_config(self, key, default=None):
                return self.value if key == 'upload_dirs' else default
        with mock.patch.object(Path, 'home', return_value=self.user):
            for value in ([str(self.user)], [str(self.home)], [str(self.root)], [str(self.user.parent)]):
                self.assertEqual(plugin._upload_dirs(Ctx(value), self.home), (), value)
            self.assertEqual(plugin._upload_dirs(Ctx([str(self.pictures)]), self.home), (str(self.pictures),))

    def test_folder_digest_names_the_set(self):
        a, b = str(self.pictures), str(self.user / 'Movies')
        self.assertRegex(uploads.folder_digest((a,)), r'^[0-9a-f]{64}$')
        self.assertEqual(uploads.folder_digest((a, b)), uploads.folder_digest((b, a)), 'a set, not a list')
        self.assertNotEqual(uploads.folder_digest((a,)), uploads.folder_digest((a, b)))
        self.assertNotEqual(uploads.folder_digest(()), uploads.folder_digest((a,)))


class NameCharacters(unittest.TestCase):
    def test_bidi_format_and_control_characters_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in ('report\u202egnp.png', 'a\u200b.png', 'b\u2066.png', 'c\x85.png', 'd\u2028.png'):
                try:
                    (folder / name).write_bytes(PNG)
                except OSError:
                    continue
                with self.assertRaises(uploads.UploadRefused) as caught:
                    uploads.resolve(str(folder / name), uploads.upload_dirs([tmp]))
                self.assertEqual(caught.exception.reason, 'invalid_name', repr(name))
            (folder / 'ok photo.png').write_bytes(PNG)
            self.assertEqual(uploads.resolve(str(folder / 'ok photo.png'), uploads.upload_dirs([tmp]))['name'], 'ok photo.png')


PNG = r25.PNG


class FolderSetBroker(BrokerBase):
    def setUp(self):
        super().setUp()
        self.tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp2.cleanup)
        self.allowed = Path(self.tmp2.name) / 'allowed'
        self.allowed.mkdir()
        (self.allowed / 'photo.png').write_bytes(PNG)
        (Path(self.tmp2.name) / 'secret.png').write_bytes(PNG)
        self.attachment.upload_dirs = uploads.upload_dirs([str(self.allowed)])

    connected = r25.ScriptBroker.connected
    script = r25.ScriptBroker.script

    def test_broker_tells_the_extension_the_folder_set_and_marks_each_upload(self):
        client, responder = self.connected()
        digest = uploads.folder_digest(self.attachment.upload_dirs)
        self.wait_for(lambda: any(m.get('type') == 'upload_folders' for m in responder.other))
        frame = [m for m in responder.other if m.get('type') == 'upload_folders'][-1]
        self.assertEqual(frame, {'type': 'upload_folders', 'profiles': {'test': {'count': 1, 'digest': digest}}})
        self.assertNotIn(str(self.allowed), json.dumps(frame), 'Chrome never learns the folder')
        value = self.script().call('chrome_upload_file', {'filePath': str(self.allowed / 'photo.png'), 'selector': 'input'})
        self.assertTrue(value['ok'], value)
        self.assertEqual(responder.commands[-1]['upload']['folders'], digest)

    def test_no_folder_frame_for_an_extension_without_uploads(self):
        _, responder = self.connected(features=('scripts-v1',))
        self.broker.command('chrome.tabs.list', {}, profile='test', caller='cron', session='cron-x')
        self.assertFalse(any(m.get('type') == 'upload_folders' for m in responder.other))

    def test_pending_cap_and_upload_slots_are_taken_before_the_file_is_read(self):
        self.connected()
        reads = []
        real = broker_module.resolve_upload

        def counting(*args, **kwargs):
            reads.append(args)
            return real(*args, **kwargs)
        with mock.patch.object(broker_module, 'resolve_upload', counting):
            with self.broker._lock:
                saved = dict(self.broker._pending)
                for n in range(64):
                    self.broker._pending['fill-%d' % n] = object()
            try:
                value = self.script().call('chrome_upload_file', {'filePath': str(self.allowed / 'photo.png')})
            finally:
                with self.broker._lock:
                    self.broker._pending.clear()
                    self.broker._pending.update(saved)
            self.assertEqual(value['error']['code'], 'busy')
            self.assertEqual(reads, [], 'refused before any read')
            # Upload slots: at most MAX_UPLOAD_READS files are held in memory at once.
            taken = [self.broker._upload_slots.acquire(blocking=False) for _ in range(broker_module.MAX_UPLOAD_READS)]
            try:
                self.assertTrue(all(taken))
                value = self.script().call('chrome_upload_file', {'filePath': str(self.allowed / 'photo.png')})
                self.assertEqual(value['error']['code'], 'busy')
                self.assertEqual(reads, [])
            finally:
                for _ in taken:
                    self.broker._upload_slots.release()
            self.assertTrue(self.script().call('chrome_upload_file', {'filePath': str(self.allowed / 'photo.png')})['ok'])
            self.assertEqual(len(reads), 1)
        # A refused file releases its slot and its pending entry.
        for _ in range(broker_module.MAX_UPLOAD_READS + 2):
            self.script().call('chrome_upload_file', {'filePath': str(Path(self.tmp2.name) / 'secret.png')})
        self.assertTrue(self.script().call('chrome_upload_file', {'filePath': str(self.allowed / 'photo.png')})['ok'])
        self.assertEqual([k for k in self.broker._pending], [])


class ScriptCliErrors(unittest.TestCase):
    def test_state_errors_print_json_not_a_traceback(self):
        parser = script_client.setup_parser(__import__('argparse').ArgumentParser())
        from sidecar_chrome_test_plugin.pairing import PairingStateUnreadable, StateNotPrivate
        for error in (OSError('/private/secret/path'), StateNotPrivate('/private/secret/path is shared'),
                      PairingStateUnreadable()):
            with tempfile.TemporaryDirectory() as tmp, mock.patch.object(script_client, '_location', side_effect=error):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch('sys.stderr', err):
                    code = script_client.run_cli(parser.parse_args(['call', 'chrome_tabs_list', '{}', '--home', tmp]),
                                                 stdin=io.StringIO(''), stdout=out)
                value = json.loads(out.getvalue())
                self.assertEqual(code, script_client.EXIT_UNAVAILABLE, type(error).__name__)
                self.assertEqual(value['ok'], False)
                self.assertEqual(value['error']['code'], 'state_unavailable')
                self.assertNotIn('/private/secret', out.getvalue() + err.getvalue())
        # A failure while sending is JSON too.
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(script_client, '_remote', side_effect=OSError('/private/x')):
            out = io.StringIO()
            code = script_client.run_cli(parser.parse_args(['call', 'chrome_tabs_list', '{}', '--home', tmp]),
                                         stdin=io.StringIO(''), stdout=out)
            self.assertEqual(code, script_client.EXIT_UNAVAILABLE)
            self.assertNotIn('/private/x', out.getvalue())


if __name__ == '__main__':
    unittest.main()
