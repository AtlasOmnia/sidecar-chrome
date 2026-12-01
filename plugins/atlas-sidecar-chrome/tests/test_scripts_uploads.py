# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""0.2.0: the script client (no-model scripts, always cron rules) and uploads from approved folders.

The broker runs on an ephemeral loopback port with a fake extension (tests/helpers.py); nothing here
contacts a real gateway, Chrome or model.
"""
import base64
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from .helpers import plugin
from .test_integration import BrokerBase
from sidecar_chrome_test_plugin import client as script_client
from sidecar_chrome_test_plugin import uploads
from sidecar_chrome_test_plugin.broker import ERROR_MESSAGES, EXTENSION_CODES, _extension_failure
from sidecar_chrome_test_plugin.catalog import BY_CANONICAL, validate

PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 24
JPEG = b'\xff\xd8\xff\xe0' + b'\x00' * 24
PLUGIN_DIR = Path(plugin.__file__).resolve().parent
POSIX = os.name != 'nt'


class Folder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.allowed = self.base / 'allowed'
        self.allowed.mkdir()
        self.outside = self.base / 'outside'
        self.outside.mkdir()
        (self.allowed / 'photo.png').write_bytes(PNG)
        (self.outside / 'secret.png').write_bytes(PNG)
        self.dirs = uploads.upload_dirs([str(self.allowed)])

    def refused(self, path, reason, dirs=None, **kw):
        with self.assertRaises(uploads.UploadRefused) as caught:
            uploads.resolve(str(path), self.dirs if dirs is None else dirs, **kw)
        self.assertEqual(caught.exception.reason, reason, str(path))


class UploadPathRules(Folder):
    def test_allowed_file_is_read_with_name_size_type_and_hash(self):
        found = uploads.resolve(str(self.allowed / 'photo.png'), self.dirs)
        self.assertEqual((found['name'], found['size'], found['type']), ('photo.png', len(PNG), 'image/png'))
        self.assertEqual(base64.b64decode(found['base64']), PNG)
        self.assertEqual(len(found['sha256']), 64)
        nested = self.allowed / 'week' / 'mon'
        nested.mkdir(parents=True)
        (nested / 'a.JPG').write_bytes(JPEG)
        self.assertEqual(uploads.resolve(str(nested / 'a.JPG'), self.dirs)['type'], 'image/jpeg')
        # The folder's resolved spelling (macOS /var -> /private/var) is the same folder.
        real = Path(os.path.realpath(self.allowed)) / 'photo.png'
        self.assertEqual(uploads.resolve(str(real), self.dirs)['name'], 'photo.png')

    def test_dotdot_relative_and_odd_paths_are_refused(self):
        self.refused(f'{self.allowed}/../outside/secret.png', 'invalid_path')
        self.refused(f'{self.allowed}/week/../photo.png', 'invalid_path')
        self.refused('photo.png', 'invalid_path')
        self.refused('', 'invalid_path')
        self.refused(f'{self.allowed}/photo\x00.png', 'invalid_path')
        for value in (None, 5, ['x']):
            with self.assertRaises(uploads.UploadRefused):
                uploads.resolve(value, self.dirs)

    def test_outside_dirs_and_no_dirs_are_refused(self):
        self.refused(self.outside / 'secret.png', 'outside_upload_dirs')
        self.refused(str(self.allowed) + '-twin/photo.png', 'outside_upload_dirs')   # prefix is not inside
        self.refused(self.allowed / 'photo.png', 'no_upload_dirs', dirs=())
        self.refused(self.allowed, 'outside_upload_dirs')   # the folder itself is not a file inside it

    @unittest.skipUnless(POSIX, 'POSIX symlinks')
    def test_symlinks_are_refused_at_every_component(self):
        (self.allowed / 'link.png').symlink_to(self.outside / 'secret.png')
        self.refused(self.allowed / 'link.png', 'symlink')
        (self.allowed / 'inside-link.png').symlink_to(self.allowed / 'photo.png')
        self.refused(self.allowed / 'inside-link.png', 'symlink')   # even a link to an allowed file
        (self.allowed / 'sub').symlink_to(self.outside, target_is_directory=True)
        self.refused(self.allowed / 'sub' / 'secret.png', 'symlink')

    def test_folders_devices_fifos_and_hard_links_are_not_regular_files(self):
        (self.allowed / 'album.png').mkdir()
        self.refused(self.allowed / 'album.png', 'not_regular')
        if POSIX:
            os.mkfifo(self.allowed / 'pipe.png')
            started = time.monotonic()
            self.refused(self.allowed / 'pipe.png', 'not_regular')
            self.assertLess(time.monotonic() - started, 2, 'a FIFO must never block the broker')
            os.link(self.outside / 'secret.png', self.allowed / 'hard.png')
            self.refused(self.allowed / 'hard.png', 'not_regular')

    def test_size_cap(self):
        (self.allowed / 'big.png').write_bytes(PNG + b'\x00' * 100)
        self.refused(self.allowed / 'big.png', 'too_large', max_bytes=64)
        self.assertEqual(uploads.MAX_UPLOAD_BYTES, 10 * 1024 * 1024)
        # base64 of the cap plus the frame's JSON stays below the 16 MiB extension frame limit.
        self.assertLess(4 * (uploads.MAX_UPLOAD_BYTES + 2) // 3 + 64 * 1024, 16 * 1024 * 1024)

    def test_type_by_name_and_bytes(self):
        (self.allowed / 'notes.txt').write_bytes(b'hello')
        self.refused(self.allowed / 'notes.txt', 'type_not_allowed')
        (self.allowed / 'key.png').write_bytes(b'{"key": "not an image"}')
        self.refused(self.allowed / 'key.png', 'type_not_allowed')
        (self.allowed / 'jpeg.png').write_bytes(JPEG)
        self.refused(self.allowed / 'jpeg.png', 'type_not_allowed')
        (self.allowed / 'clip.mp4').write_bytes(b'\x00\x00\x00\x18ftypisom' + b'\x00' * 16)
        self.assertEqual(uploads.resolve(str(self.allowed / 'clip.mp4'), self.dirs)['type'], 'video/mp4')
        (self.allowed / 'anim.gif').write_bytes(b'GIF89a' + b'\x00' * 10)
        (self.allowed / 'pic.webp').write_bytes(b'RIFF\x00\x00\x00\x00WEBPVP8 ')
        self.assertEqual(uploads.resolve(str(self.allowed / 'anim.gif'), self.dirs)['type'], 'image/gif')
        self.assertEqual(uploads.resolve(str(self.allowed / 'pic.webp'), self.dirs)['type'], 'image/webp')

    def test_upload_dirs_setting_keeps_absolute_folders_only(self):
        value = [str(self.allowed), 'relative/dir', '', 5, '/', str(self.allowed) + '/']
        self.assertEqual(uploads.upload_dirs(value), (str(self.allowed),))
        self.assertEqual(uploads.invalid_upload_dirs(value), 5)
        self.assertEqual(uploads.upload_dirs('not a list'), ())
        self.assertEqual(uploads.upload_dirs(['C:\\', 'C:\\Photos'], windows=True), ('C:\\Photos',))


class UploadSchema(unittest.TestCase):
    def test_file_path_is_a_plugin_parameter_of_upload_only(self):
        spec = BY_CANONICAL['chrome.uploadFile']['parameters']['properties']['filePath']
        self.assertEqual(spec['type'], 'string')
        self.assertIn('upload_dirs', spec['description'])
        validate('chrome.uploadFile', {'filePath': '/x/y.png', 'selector': 'input[type=file]'})
        with self.assertRaises(ValueError):
            validate('chrome.navigate', {'url': 'https://x.example', 'filePath': '/x/y.png'})
        self.assertIn('scripts_disabled', EXTENSION_CODES)
        self.assertEqual(_extension_failure({'code': 'scripts_disabled'})['error']['message'], ERROR_MESSAGES['scripts_disabled'])
        self.assertNotIn('file_not_allowed', EXTENSION_CODES)   # only the broker decides about files


class ScriptBroker(BrokerBase):
    def setUp(self):
        super().setUp()
        self.tmp2 = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp2.cleanup)
        self.allowed = Path(self.tmp2.name) / 'allowed'
        self.allowed.mkdir()
        (self.allowed / 'photo.png').write_bytes(PNG)
        (Path(self.tmp2.name) / 'secret.png').write_bytes(PNG)
        self.attachment.upload_dirs = uploads.upload_dirs([str(self.allowed)])

    def connected(self, features=('scripts-v1', 'uploads-v1'), answer=None):
        token = self.pair()
        client, responder = self.connect(token, **({'answer': answer} if answer else {}))
        if features is not None:
            client.send({'type': 'links', 'profiles': ['test'], 'features': list(features)})
            self.wait_for(lambda: self.broker._sessions['Chrome'].features == frozenset(features))
        return client, responder

    def script(self, session=None):
        value = script_client.SidecarClient(home=Path(self.tmp.name) / 'profiles' / 'test', session=session)
        value._root, value._key_dir = self.store.root, self.key_dir
        return value

    def test_script_client_always_sends_caller_cron_and_client_script(self):
        _, responder = self.connected()
        run = self.script()
        self.assertEqual(run.profile, 'test')
        self.assertEqual(run.call('chrome_tabs_list'), {'ok': True, 'data': {'echo': 'chrome.tabs.list'}})
        self.assertEqual(run.call('chrome.tabs.create', {'url': 'https://example.invalid/'})['ok'], True)
        first, second = responder.commands
        for frame in (first, second):
            self.assertEqual((frame['caller'], frame['client'], frame['profile']), ('cron', 'script', 'test'))
            self.assertTrue(frame['session'].startswith('script-'))
        self.assertEqual(first['session'], second['session'], 'one session per script run')
        self.assertNotEqual(self.script().wire_session, run.wire_session, 'a new run gets a new session')
        self.assertEqual(self.script(session='run-1').wire_session, self.script(session='run-1').wire_session)
        # No argument can change the caller: the schema refuses unknown keys, and "caller" is not a tool argument.
        self.assertEqual(run.call('chrome.tabs.list', {'caller': 'chat'})['error']['code'], 'invalid_args')
        self.assertEqual(len(responder.commands), 2)

    def test_script_commands_never_reach_an_extension_without_the_scripts_feature(self):
        _, responder = self.connected(features=None)
        value = self.script().call('chrome_tabs_list')
        self.assertEqual(value['error']['code'], 'scripts_disabled')
        self.assertEqual(responder.commands, [])
        # Agent commands are unaffected.
        self.assertTrue(self.broker.command('chrome.tabs.list', {}, profile='test', caller='cron', session='cron-x')['ok'])

    def test_extension_scripts_disabled_answer_maps_to_fixed_text(self):
        self.connected(answer=lambda m: {'ok': False, 'error': {'code': 'scripts_disabled', 'message': 'page text'}})
        value = self.script().call('chrome_tabs_list')
        self.assertEqual(value['error']['code'], 'scripts_disabled')
        self.assertEqual(value['error']['message'], ERROR_MESSAGES['scripts_disabled'])
        self.assertNotIn('page text', json.dumps(value))
        self.assertIs(value['error']['retryable'], False)   # 0.3.0: plus a fixed remediation

    def test_client_script_with_an_attended_caller_is_refused_before_chrome(self):
        _, responder = self.connected()
        for caller in ('chat', 'panel', 'cli', 'unknown'):
            value = plugin._remote(self.key_dir, self.store.root, 'test', 'chrome.tabs.list', {}, caller,
                                   session='script-' + 'a' * 32, client='script')
            self.assertEqual(value['error']['code'], 'invalid_args', caller)
            self.assertEqual(self.broker.command('chrome.tabs.list', {}, profile='test', caller=caller, session='s-1',
                                                 client='script')['error']['code'], 'invalid_args')
        for client in ('SCRIPT', 'admin', 5):
            value = plugin._remote(self.key_dir, self.store.root, 'test', 'chrome.tabs.list', {}, 'cron',
                                   session='script-' + 'a' * 32, client=client)
            self.assertEqual(value['error']['code'], 'invalid_args', client)
        self.assertEqual(responder.commands, [])

    def test_upload_by_path_sends_bytes_and_upload_metadata_only_from_approved_folders(self):
        _, responder = self.connected()
        run = self.script()
        value = run.call('chrome_upload_file', {'filePath': str(self.allowed / 'photo.png'), 'selector': 'input[type=file]'})
        self.assertTrue(value['ok'], value)
        frame = responder.commands[0]
        self.assertNotIn('filePath', frame['args'])
        self.assertEqual((frame['args']['fileName'], frame['args']['mimeType']), ('photo.png', 'image/png'))
        self.assertEqual(base64.b64decode(frame['args']['fileBase64']), PNG)
        self.assertEqual(frame['upload'], {'source': 'approved_dir', 'name': 'photo.png', 'size': len(PNG), 'type': 'image/png',
                                           'sha256': uploads.hashlib.sha256(PNG).hexdigest(),
                                           'folders': uploads.folder_digest(self.attachment.upload_dirs)})   # R27
        self.assertNotIn(str(self.allowed), json.dumps(frame), 'Chrome never learns the folder')
        # Escapes and odd files: refused by the broker, nothing sent to Chrome.
        for path, reason in ((Path(self.tmp2.name) / 'secret.png', 'outside_upload_dirs'),
                             (f'{self.allowed}/../secret.png', 'invalid_path'), ('photo.png', 'invalid_path'),
                             (self.allowed, 'outside_upload_dirs')):
            value = run.call('chrome_upload_file', {'filePath': str(path), 'selector': 'input'})
            self.assertEqual((value['error']['code'], value['error']['reason']), ('file_not_allowed', reason), path)
            self.assertNotIn(str(self.allowed), value['error']['message'])
        self.assertEqual(len(responder.commands), 1)
        # A model-chosen file plus a path is ambiguous: refused.
        value = self.broker.command('chrome.uploadFile', {'filePath': str(self.allowed / 'photo.png'), 'fileBase64': 'AA=='},
                                    profile='test', caller='cron', session='cron-x')
        self.assertEqual(value['error']['code'], 'invalid_args')
        # Agent uploads by path follow the same folder rules (client agent, still marked approved_dir).
        value = self.broker.command('chrome.uploadFile', {'filePath': str(self.allowed / 'photo.png')}, profile='test',
                                    caller='cron', session='cron-x')
        self.assertTrue(value['ok'])
        self.assertEqual((responder.commands[-1]['client'], responder.commands[-1]['upload']['source']), ('agent', 'approved_dir'))
        # Bytes given directly carry no upload marker (the extension keeps asking for them).
        self.broker.command('chrome.uploadFile', {'fileBase64': base64.b64encode(PNG).decode(), 'fileName': 'p.png'},
                            profile='test', caller='cron', session='cron-x')
        self.assertNotIn('upload', responder.commands[-1])

    def test_another_profiles_folders_are_not_this_profiles(self):
        self.connected()
        other = self.hub.attach('other', key_dir=Path(self.tmp.name) / 'profiles' / 'other' / 'sidecar-chrome',
                                upload_dirs=uploads.upload_dirs([self.tmp2.name]))
        self.addCleanup(self.hub.detach, other)
        self.assertEqual(self.broker.upload_dirs('other'), (os.path.normpath(self.tmp2.name),))
        value = self.script().call('chrome_upload_file', {'filePath': str(Path(self.tmp2.name) / 'secret.png')})
        self.assertEqual(value['error']['reason'], 'outside_upload_dirs')

    def test_cli_exit_codes(self):
        self.connected()
        home = Path(self.tmp.name) / 'profiles' / 'test'
        original = script_client.SidecarClient.__init__

        def patched(client, *args, **kwargs):
            original(client, *args, **kwargs)
            client._root, client._key_dir = self.store.root, self.key_dir
        script_client.SidecarClient.__init__ = patched
        self.addCleanup(setattr, script_client.SidecarClient, '__init__', original)
        parser = script_client.setup_parser(__import__('argparse').ArgumentParser())

        def run(*argv, stdin=''):
            out = io.StringIO()
            code = script_client.run_cli(parser.parse_args(list(argv)), stdin=io.StringIO(stdin), stdout=out)
            return code, out.getvalue()
        code, out = run('call', 'chrome_tabs_list', '{}', '--home', str(home))
        self.assertEqual((code, json.loads(out)['ok']), (0, True))
        code, out = run('call', 'chrome_tabs_list', '-', '--home', str(home), stdin='{"includeDetails": true}')
        self.assertEqual(code, 0)
        self.assertEqual(run('call', 'chrome_nope', '{}', '--home', str(home))[0], 2)
        self.assertEqual(run('call', 'chrome_tabs_list', '{bad', '--home', str(home))[0], 2)
        self.assertEqual(run('call', 'chrome_tabs_list', '{"x": 1}', '--home', str(home))[0], 2)
        self.assertEqual(run('call', 'chrome_tabs_list', '{}', '--session', '../x', '--home', str(home))[0], 2)
        code, out = run('call', 'chrome_upload_file', json.dumps({'filePath': '/etc/hosts.png'}), '--home', str(home))
        self.assertEqual((code, json.loads(out)['error']['code']), (1, 'file_not_allowed'))
        self.assertTrue(run('new-session')[1].startswith('run-'))


class ScriptClientStandalone(unittest.TestCase):
    def test_loader_runs_from_its_own_folder_and_reports_not_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'profiles' / 'p1'
            home.mkdir(parents=True)
            env = {k: v for k, v in os.environ.items() if not k.startswith(('HERMES_', '_HERMES'))}
            env['HERMES_HOME'] = str(home)
            script = str(PLUGIN_DIR / 'atlas_sidecar_chrome_client.py')
            listed = subprocess.run([sys.executable, '-I', script, 'tools'], capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assertIn('chrome_upload_file', listed.stdout.split())
            # 0.3.0: --wait-seconds 0 (the default 45 s wait for a gateway has its own tests in test_r30_cron_reliability).
            called = subprocess.run([sys.executable, '-I', script, 'call', 'chrome_tabs_list', '{}', '--wait-seconds', '0'],
                                    capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(called.returncode, 3, called.stdout + called.stderr)
            self.assertEqual(json.loads(called.stdout)['error']['code'], 'not_running')

    def test_profile_and_key_folder_come_from_the_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'profiles' / 'social'
            client = script_client.SidecarClient(home=home)
            self.assertEqual(client.profile, 'social')
            if POSIX:
                self.assertEqual(client._key_dir, home / 'sidecar-chrome')
            self.assertEqual(script_client.SidecarClient(home=Path(tmp)).profile, 'default')
            with self.assertRaises(ValueError):
                script_client.SidecarClient(home=home, session='bad session')


if __name__ == '__main__':
    unittest.main()
