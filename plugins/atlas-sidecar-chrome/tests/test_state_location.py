# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""I3: where the secret state lives (one helper, per platform), the read-only doctor, the Windows move
from the Hermes root, and the Windows rules for the new location (mocked here; real NTFS at the end)."""
import contextlib
import hashlib
import io
import json
import ntpath
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from .helpers import EXT, PORT, pair_body, plugin
from .test_plugin import FakeCtx, free_port
from .test_security_r2 import OTHER_SID, SID, FakeSecurity
from sidecar_chrome_test_plugin import location as location_module
from sidecar_chrome_test_plugin import pairing as pairing_module
from sidecar_chrome_test_plugin.pairing import PairingStore, StateNotPrivate

FOREIGN_READ = f'O:{SID}D:AI(A;OICIID;0x1200a9;;;{OTHER_SID})(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;{SID})'
FOREIGN_MODIFY = f'O:{SID}D:AI(A;OICIID;0x1301bf;;;{OTHER_SID})(A;OICIID;FA;;;SY)(A;OICIID;FA;;;{SID})'
WIDENED_HERMES_HOME = (f'O:{SID}D:AI(A;OICIID;0x1301bf;;;S-1-5-21-239250191-1299237067-2802943111-1007)'
                     '(A;OICIID;0x1301bf;;;S-1-5-21-2825464426-268135498-31390744-1873850526)'
                     '(A;ID;FA;;;S-1-15-3-2968813833-811790644-2202111208-3784096404-1081847329-2708967783-1438471679)'
                     f'(A;OICIID;FA;;;{SID})(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)')   # a widened Windows Hermes home, as seen on a real install


def tree(root):
    """Every path below ``root`` with type, size and mode: a before/after fingerprint."""
    out = {}
    for path in sorted(Path(root).rglob('*')):
        st = os.lstat(path)
        out[str(path)] = (stat.S_IFMT(st.st_mode), st.st_size if stat.S_ISREG(st.st_mode) else 0, st.st_mode, st.st_mtime_ns)
    return out


class Applying(FakeSecurity):
    """FakeSecurity whose apply() really makes the path private (its read-back changes)."""

    def apply(self, path, sddl):
        super().apply(path, sddl)
        self.acls.pop(Path(path).name, None)
        return True


@contextlib.contextmanager
def nothing_written(security=None):
    """Fail on any filesystem or ACL change while the block runs (the doctor must only read)."""
    def refuse(*_args, **_kwargs):
        raise AssertionError('the doctor changed something')
    real_open = os.open

    def read_only_open(path, flags, *args, **kwargs):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise AssertionError('the doctor opened a file for writing')
        return real_open(path, flags, *args, **kwargs)
    patches = [mock.patch.object(os, name, refuse) for name in
               ('mkdir', 'makedirs', 'chmod', 'unlink', 'remove', 'replace', 'rename', 'rmdir', 'symlink')]
    patches += [mock.patch.object(os, 'open', read_only_open),
                mock.patch.object(pairing_module, 'write_private', refuse),
                mock.patch.object(pairing_module, 'secure_dir', refuse),
                mock.patch.object(pairing_module, 'private_permissions', refuse)]
    if security is not None:
        patches += [mock.patch.object(security, name, refuse) for name in ('apply', 'create_directory', 'create_file')]
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        yield


# --- the location helper, one test per platform ----------------------------------------------------

class LocationHelper(unittest.TestCase):
    def setUp(self):
        # The Windows rules on any OS: on real Windows root_id would open these (nonexistent) folders to read
        # their identity, so give every folder the text-only identity used elsewhere (serial and file id 0).
        # The real identity is covered by test_security_r3.RootIdentityRealWindows.
        patcher = mock.patch.object(location_module, 'windows_folder_identity',
                                    lambda text, kernel32=None: (ntpath.normpath(text), 0, 0))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_posix_keeps_the_hermes_root(self):
        root = Path('/srv/h/.hermes')
        home = root / 'profiles' / 'work'
        loc = location_module.state_location(home, root, 'work', windows=False)
        self.assertEqual(loc.platform, 'posix')
        self.assertEqual(loc.anchor, root)
        self.assertEqual(loc.pairing_file, root / 'sidecar-chrome' / 'pairing.json')
        self.assertEqual(loc.key_file, home / 'sidecar-chrome' / 'command-work.key')
        self.assertEqual(loc.screenshots_dir, home / 'sidecar-chrome' / 'screenshots')
        self.assertIsNone(loc.old_pairing_dir)
        default = location_module.state_location(root, root, 'default', windows=False)
        self.assertEqual(default.key_dir, default.pairing_dir)   # the default profile's home is the root

    def test_windows_uses_a_per_user_folder_per_hermes_root(self):
        anchor = Path('/lad')   # the platform's Path type; the rules are Windows'
        root = Path('/h/hermes')
        home = root / 'profiles' / 'Moderation'
        loc = location_module.state_location(home, root, 'Moderation', windows=True, local_appdata_dir=anchor)
        rid = location_module.root_id(root, True)
        self.assertRegex(rid, r'^[0-9a-f]{16}$')
        self.assertEqual(loc.platform, 'windows')
        self.assertEqual(loc.anchor, anchor)
        self.assertEqual(loc.base, anchor / 'Atlas Omnia' / 'Sidecar for Chrome' / rid)
        self.assertEqual(loc.pairing_file, loc.base / 'pairing.json')
        slug = location_module.profile_slug('Moderation')
        self.assertEqual(loc.key_file, loc.base / 'profiles' / slug / 'command-Moderation.key')
        self.assertEqual(loc.screenshots_dir, loc.base / 'profiles' / slug / 'screenshots')
        self.assertEqual((loc.old_pairing_dir, loc.old_key_dir), (root / 'sidecar-chrome', home / 'sidecar-chrome'))
        self.assertFalse(str(loc.base).startswith(str(root)))   # nothing in the Hermes root any more
        other = location_module.state_location(Path('/h/hermes2'), Path('/h/hermes2'), 'default', windows=True,
                                               local_appdata_dir=anchor)
        self.assertNotEqual(other.base, loc.base)   # two installs never share state
        same_root = location_module.state_location(root, root, 'default', windows=True, local_appdata_dir=anchor)
        self.assertEqual(same_root.base, loc.base)  # profiles of one root share pairing.json
        self.assertNotEqual(same_root.key_dir, loc.key_dir)

    def test_root_id_formula(self):
        # R3 B3: Windows-mode runs on another OS without a folder identity hash the normalized text with
        # serial and file id 0 (the real formula, with identity, is tested in test_security_r3).
        expected = hashlib.sha256(b'win|c:\\users\\user\\appdata\\local\\hermes|00000000|0000000000000000').hexdigest()[:16]
        self.assertEqual(location_module.root_id('C:\\Users\\user\\AppData\\Local\\hermes', True), expected)
        self.assertEqual(location_module.root_id('c:/users/USER/AppData/Local/hermes/', True), expected)
        self.assertNotEqual(location_module.root_id('C:\\Users\\user\\AppData\\Local\\hermes2', True), expected)

    def test_profile_slugs_are_safe_and_distinct(self):
        slug = location_module.profile_slug
        # R4 K1: the full sha256 is always appended (R3 B5 had 8 hex), the readable part stays.
        self.assertRegex(slug('default'), r'^default-[0-9a-f]{64}$')
        self.assertRegex(slug('moderation_2-x'), r'^moderation_2-x-[0-9a-f]{64}$')
        made = [slug(p) for p in ('Work', 'work', 'con', 'COM1', 'a.b', 'a.')]
        self.assertRegex(made[1], r'^work-[0-9a-f]{64}$')
        self.assertRegex(made[0], r'^work-[0-9a-f]{64}$')
        self.assertEqual(len(set(made)), len(made))
        for value in made:
            self.assertRegex(value, r'^[a-z0-9_][a-z0-9_-]*$')
            self.assertNotIn(value, ('con', 'com1'))
        with self.assertRaises(ValueError):
            slug('../x')

    def test_local_appdata_source(self):
        self.assertEqual(location_module.local_appdata({'LOCALAPPDATA': '/abs/lad'} if os.name != 'nt'
                                                       else {'LOCALAPPDATA': 'C:\\abs\\lad'}),
                         Path('/abs/lad') if os.name != 'nt' else Path('C:\\abs\\lad'))
        fallback = location_module.local_appdata({'LOCALAPPDATA': 'relative\\lad'})
        self.assertTrue(fallback.is_absolute())

    def test_plugin_uses_the_helper_for_this_platform(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.object(plugin, '_root', lambda home: root):
                with mock.patch.object(pairing_module, '_WINDOWS', False):
                    self.assertEqual(plugin._location(root / 'profiles' / 'w', 'w').key_dir,
                                     root / 'profiles' / 'w' / 'sidecar-chrome')
                with mock.patch.object(pairing_module, '_WINDOWS', True), \
                        mock.patch.dict(os.environ, {'LOCALAPPDATA': str(root / 'lad')}):
                    loc = plugin._location(root / 'profiles' / 'w', 'w')
                    self.assertEqual(loc.anchor, root / 'lad')
                    self.assertEqual(loc.key_dir.parent.parent.parent.name, 'Sidecar for Chrome')


# --- Windows rules for the new location (mocked ACLs, real files) ------------------------------------

class WindowsLocationMocked(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / 'hermes'          # the Hermes root: deliberately NOT private below
        self.home = self.root / 'profiles' / 'moderation'
        self.home.mkdir(parents=True)
        self.anchor = self.tmp / 'lad'
        self.anchor.mkdir()
        self.loc = location_module.state_location(self.home, self.root, 'moderation', windows=True,
                                                  local_appdata_dir=self.anchor)

    def run_windows(self, security, action):
        with mock.patch.object(pairing_module, '_WINDOWS', True), \
                mock.patch.object(pairing_module, '_windows_security', security), \
                mock.patch.object(pairing_module.os, 'chmod', side_effect=AssertionError('chmod on Windows')):
            return action()

    def write_key(self):
        return pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)

    def test_works_where_the_hermes_root_is_not_private(self):
        security = Applying({'hermes': WIDENED_HERMES_HOME, 'lad': FOREIGN_READ})
        # The old location is refused, as on a real widened install:
        with self.assertRaises(StateNotPrivate) as error:
            self.run_windows(security, lambda: pairing_module.write_command_key(
                self.home / 'sidecar-chrome', self.root, 'moderation', 8670))
        self.assertIn('the Hermes home is not private', error.exception.reason)
        # The new one works:
        key = self.run_windows(security, self.write_key)
        store = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        code = self.run_windows(security, lambda: store.create_code('moderation'))
        self.assertRegex(code, r'^[A-HJ-NP-Z2-9]{4}-')
        self.assertEqual(self.run_windows(security, lambda: pairing_module.read_command_key(
            self.loc.key_dir, self.loc.anchor, 'moderation')), (key, 8670))
        mkdirs = [c for c in security.calls if c[0] == 'mkdir']
        self.assertEqual([c[1] for c in mkdirs], ['Atlas Omnia', 'Sidecar for Chrome', self.loc.root_id, 'profiles',
                                                  location_module.profile_slug('moderation')])
        self.assertTrue(all(c[2] == pairing_module.private_sddl(SID, True) for c in mkdirs))
        self.assertEqual([p for p in self.root.rglob('*') if p.is_file()], [])   # nothing in the Hermes root
        # Shared Atlas Omnia folders are checked, never re-permissioned; the anchor neither.
        applied = {c[1] for c in security.calls if c[0] == 'apply'}
        self.assertFalse(applied & {'lad', 'Atlas Omnia', 'Sidecar for Chrome'})

    def test_anchor_may_be_readable_never_writable_by_others(self):
        security = Applying({'lad': FOREIGN_MODIFY})
        with self.assertRaises(StateNotPrivate) as error:
            self.run_windows(security, self.write_key)
        self.assertIn('local application data folder is not private', error.exception.reason)
        self.assertEqual(list(self.anchor.iterdir()), [])

    def test_shared_folder_rules(self):
        (self.anchor / 'Atlas Omnia').mkdir()
        security = Applying({'Atlas Omnia': FOREIGN_READ})
        self.run_windows(security, self.write_key)
        self.assertNotIn('Atlas Omnia', {c[1] for c in security.calls if c[0] == 'apply'})   # read is fine, kept
        security = Applying({'Atlas Omnia': FOREIGN_MODIFY})
        with self.assertRaises(StateNotPrivate) as error:
            self.run_windows(security, self.write_key)
        self.assertIn('Atlas Omnia folder', error.exception.reason)

    def test_state_folders_themselves_are_private(self):
        (self.loc.base / 'profiles').mkdir(parents=True)
        security = Applying({'profiles': FOREIGN_READ})
        self.run_windows(security, self.write_key)
        self.assertIn('profiles', {c[1] for c in security.calls if c[0] == 'apply'})   # foreign read removed
        self.assertNotIn('profiles', security.acls)
        security = Applying({'profiles': FOREIGN_MODIFY})
        with self.assertRaises(StateNotPrivate) as error:
            self.run_windows(security, self.write_key)
        self.assertIn('state directory is not private', error.exception.reason)
        security = FakeSecurity({'profiles': FOREIGN_READ})   # tightening not confirmed: refused
        with self.assertRaises(StateNotPrivate):
            self.run_windows(security, self.write_key)

    # -- doctor (Windows rules) --
    def doctor(self, security):
        with mock.patch.object(pairing_module, '_WINDOWS', True), \
                mock.patch.object(pairing_module, '_windows_security', security), nothing_written(security):
            return location_module.doctor_report(self.loc)

    def test_doctor_reads_only_and_agrees_with_the_writer(self):
        security = Applying({'hermes': WIDENED_HERMES_HOME, 'lad': FOREIGN_READ})
        before = tree(self.tmp)
        report = self.doctor(security)
        self.assertEqual(tree(self.tmp), before)
        self.assertTrue(report['ok'], report)
        self.assertEqual(report['stateFolder'], str(self.loc.base))
        self.assertEqual(report['rootId'], self.loc.root_id)
        self.assertEqual([c['check'] for c in report['checks']][:2], ['local application data folder', 'Atlas Omnia folder'])
        self.assertTrue(any('missing' in c['detail'] for c in report['checks']))
        self.assertNotIn('oldState', report)
        self.run_windows(security, self.write_key)                     # doctor said ok: the writer agrees
        report = self.doctor(security)
        self.assertTrue(report['ok'], report)
        self.assertIn(str(self.loc.key_file), [c['path'] for c in report['checks'] if c['check'] == 'command key file'])
        for bad, where in (({'lad': FOREIGN_MODIFY}, 'local application data folder'),
                           ({'Sidecar for Chrome': FOREIGN_MODIFY}, 'Atlas Omnia folder'),
                           ({self.loc.root_id: FOREIGN_MODIFY}, 'state folder'),
                           ({'command-moderation.key': f'O:{SID}D:(A;;FA;;;{SID})(A;;FR;;;{OTHER_SID})'}, 'command key file')):
            with self.subTest(where=where):
                security = Applying(bad)
                report = self.doctor(security)
                self.assertFalse(report['ok'])
                self.assertIn(where, [c['check'] for c in report['checks'] if not c['ok']])
                with self.assertRaises(StateNotPrivate):               # doctor said fail: the writer refuses
                    self.run_windows(security, lambda: pairing_module.read_private(self.loc.key_file, self.loc.anchor)
                                     if where == 'command key file' else self.write_key())
        text = location_module.doctor_text(report)
        self.assertIn('read-only', text)
        self.assertIn('FAIL command key file', text)
        self.assertNotIn('icacls', text)          # never suggests changing (weakening) permissions
        self.assertNotIn('grant', text.lower())

    # -- move from the Hermes root --
    def old_store(self, security):
        old = PairingStore(self.loc.old_pairing_dir, root=self.root)
        code = self.run_windows(security, lambda: old.create_code('moderation'))
        body = pair_body(code, port=PORT)
        return old, self.run_windows(security, lambda: old.pair(body['extensionId'], body['nc'], body['mac'], port=PORT))

    def test_private_old_state_moves_once(self):
        security = Applying()
        old, paired = self.old_store(security)
        self.assertTrue(paired)
        self.assertEqual(self.doctor(security)['oldState']['status'], 'importable')
        new = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        self.assertEqual(self.run_windows(security, lambda: location_module.adopt_old_state(self.loc, new)), 'imported')
        entry = self.run_windows(security, lambda: new.get(paired['pairing']))
        self.assertEqual(entry['profile'], 'moderation')
        self.assertFalse((self.loc.old_pairing_dir / 'pairing.json').exists())
        self.assertEqual(self.run_windows(security, lambda: location_module.adopt_old_state(self.loc, new)), 'none')

    def test_old_state_that_is_not_private_is_ignored(self):
        old, paired = self.old_store(Applying())
        before = (self.loc.old_pairing_dir / 'pairing.json').read_bytes()
        security = Applying({'hermes': WIDENED_HERMES_HOME})
        report = self.doctor(security)
        self.assertTrue(report['ok'])   # the new location is fine
        self.assertTrue(report['oldState']['status'].startswith('ignored: '))
        self.assertIn('Pair again', location_module.doctor_text(report))
        new = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        with self.assertLogs(location_module.log, 'WARNING'):
            self.assertEqual(self.run_windows(security, lambda: location_module.adopt_old_state(self.loc, new)), 'ignored')
        self.assertIsNone(self.run_windows(security, lambda: new.get(paired['pairing'])))
        self.assertEqual((self.loc.old_pairing_dir / 'pairing.json').read_bytes(), before)   # left as found

    def test_new_state_wins_over_old(self):
        security = Applying()
        old, paired = self.old_store(security)
        new = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        self.run_windows(security, lambda: new.create_code('default'))
        self.assertEqual(self.run_windows(security, lambda: location_module.adopt_old_state(self.loc, new)), 'kept')
        self.assertIsNone(self.run_windows(security, lambda: new.get(paired['pairing'])))
        self.assertTrue((self.loc.old_pairing_dir / 'pairing.json').exists())


# --- doctor on POSIX (real permissions) --------------------------------------------------------------

@unittest.skipIf(os.name == 'nt', 'POSIX permissions')
class PosixDoctor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'root'
        self.root.mkdir(mode=0o700)
        self.home = self.root / 'profiles' / 'work'
        self.loc = location_module.state_location(self.home, self.root, 'work', windows=False)

    def report(self):
        with nothing_written():
            return location_module.doctor_report(self.loc)

    def test_fresh_written_and_broken(self):
        if pairing_module._mount_info(self.root) and pairing_module._mount_info(self.root)[0] & pairing_module._MNT_IGNORE_OWNERSHIP:
            self.skipTest('volume ignores ownership')
        before = tree(self.root)
        report = self.report()
        self.assertEqual(tree(self.root), before)
        self.assertTrue(report['ok'], report)
        self.assertEqual(report['platform'], 'posix')
        self.assertEqual(report['pairingFile'], str(self.root / 'sidecar-chrome' / 'pairing.json'))
        self.assertNotIn('oldState', report)
        pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'work', 8670)
        PairingStore(self.loc.pairing_dir, root=self.loc.anchor).create_code('work')
        report = self.report()
        self.assertTrue(report['ok'], report)
        self.assertIn('private (0600)', [c['detail'] for c in report['checks'] if c['check'] == 'command key file'])
        os.chmod(self.loc.key_file, 0o644)
        report = self.report()
        self.assertFalse(report['ok'])
        self.assertIn('command key file', [c['check'] for c in report['checks'] if not c['ok']])
        os.chmod(self.loc.key_file, 0o600)
        os.chmod(self.root, 0o777)
        try:
            report = self.report()
            self.assertFalse(report['ok'])
            self.assertEqual([c['check'] for c in report['checks'] if not c['ok']], ['Hermes root'])
            with self.assertRaises(StateNotPrivate):   # agrees with the writer
                pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'work', 8670)
        finally:
            os.chmod(self.root, 0o700)


# --- the doctor from Hermes and from a terminal --------------------------------------------------------

class DoctorEntryPoints(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'root'
        self.root.mkdir(mode=0o700)
        self.home = self.root / 'profiles' / 'work'
        self.home.mkdir(parents=True, mode=0o700)

    def test_slash_command_is_read_only(self):
        for patch in (mock.patch.object(plugin, '_home', lambda: self.home),
                      mock.patch.object(plugin, '_root', lambda home: self.root),
                      mock.patch.object(plugin, '_api_key', lambda: 'k')):
            patch.start()
            self.addCleanup(patch.stop)
        ctx = FakeCtx({'broker_port': free_port()})
        plugin.register(ctx)
        self.addCleanup(ctx.unload)
        before = tree(self.root.parent)
        text = ctx.commands['sidecar-chrome']('doctor')
        self.assertEqual(tree(self.root.parent), before)
        self.assertIn('read-only: nothing was changed', text)
        self.assertIn(str(plugin.state_location(self.home, self.root, 'work').key_file), text)
        self.assertIn('Usage', ctx.commands['sidecar-chrome']('doctor now'))

    def test_terminal_doctor_without_hermes(self):
        script = Path(plugin.__file__).parent / 'doctor.py'
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('HERMES', 'PYTHON'))}
        before = tree(self.root.parent)
        done = subprocess.run([sys.executable, '-B', '-I', str(script), '--hermes-home', str(self.home), '--json'],
                              capture_output=True, text=True, encoding='utf-8', env=env, timeout=60)
        self.assertEqual(tree(self.root.parent), before)
        report = json.loads(done.stdout)
        self.assertEqual(done.returncode, 0 if report['ok'] else 1, done.stderr)
        self.assertEqual(report['profile'], 'work')
        # Hermes's own root rule when hermes_constants is importable (a home under ~/.hermes maps to it).
        root = plugin._root(self.home)
        self.assertEqual(report['hermesRoot'], str(root))
        self.assertEqual(report['commandKeyFile'], str(plugin.state_location(self.home, root, 'work').key_file))
        self.assertEqual(Path(report['commandKeyFile']).name, 'command-work.key')


# --- real NTFS -----------------------------------------------------------------------------------------

@unittest.skipUnless(os.name == 'nt', 'real Windows ACLs')
class WindowsRealLocation(unittest.TestCase):
    """I3 on a real NTFS volume: a Hermes root other users can modify (as seen on a real install) no longer
    stops Sidecar, because its state lives in a private per-user folder."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.security = pairing_module._windows_security()
        self.assertTrue(self.security.apply(self.tmp, pairing_module.private_sddl(self.security.sid, True)))
        self.anchor = self.tmp / 'LocalAppData'
        self.anchor.mkdir()
        self.root = self.tmp / 'hermes'
        self.home = self.root / 'profiles' / 'moderation'
        self.home.mkdir(parents=True)
        self.icacls(self.root, '/grant', '*S-1-5-11:(OI)(CI)(M)')   # Authenticated Users: Modify
        self.loc = location_module.state_location(self.home, self.root, 'moderation', local_appdata_dir=self.anchor)

    def icacls(self, path, *args):
        return subprocess.run(['icacls', str(path), *args], check=True, capture_output=True, text=True).stdout

    def sddls(self):
        return {str(p): (p.is_dir(), self.security.read(p)) for p in sorted(self.tmp.rglob('*'))}

    def private(self, path, directory):
        return pairing_module.acl_is_private(self.security.read(path), self.security.sid, directory)

    def test_state_works_under_a_hermes_root_others_can_modify(self):
        self.assertEqual(self.loc.platform, 'windows')
        with self.assertRaises(StateNotPrivate):   # the old location fails, as on a real widened install
            pairing_module.write_command_key(self.home / 'sidecar-chrome', self.root, 'moderation', 8670)
        key = pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)
        store = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        store.create_code('moderation')
        self.assertEqual(store.pending_profiles(), ['moderation'])
        self.assertEqual(pairing_module.read_command_key(self.loc.key_dir, self.loc.anchor, 'moderation'), (key, 8670))
        for directory in (self.anchor / 'Atlas Omnia', self.anchor / 'Atlas Omnia' / 'Sidecar for Chrome', self.loc.base,
                          self.loc.base / 'profiles', self.loc.key_dir):
            self.assertTrue(self.private(directory, True), directory)   # created private
        for path in (self.loc.key_file, self.loc.pairing_file):
            self.assertTrue(self.private(path, False), path)
        self.assertEqual([p for p in self.root.rglob('*') if p.is_file()], [])
        report = location_module.doctor_report(self.loc)
        self.assertTrue(report['ok'], report)

    def test_anchor_readable_ok_writable_refused(self):
        self.icacls(self.anchor, '/grant', '*S-1-1-0:(OI)(CI)(RX)')
        pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)
        self.icacls(self.anchor, '/grant', '*S-1-1-0:(OI)(CI)(M)')
        self.assertFalse(location_module.doctor_report(self.loc)['ok'])
        with self.assertRaises(StateNotPrivate):
            pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)

    def test_foreign_read_on_a_state_folder_is_removed_write_refused(self):
        profiles = self.loc.base / 'profiles'
        profiles.mkdir(parents=True)
        self.icacls(profiles, '/grant', '*S-1-1-0:(OI)(CI)(RX)')
        pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)
        self.assertTrue(self.private(profiles, True))
        self.icacls(profiles, '/grant', '*S-1-1-0:(OI)(CI)(M)')
        with self.assertRaises(StateNotPrivate):
            pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)

    def test_doctor_creates_nothing_on_ntfs(self):
        before = self.sddls()
        report = location_module.doctor_report(self.loc)
        self.assertEqual(self.sddls(), before)
        self.assertTrue(report['ok'], report)
        self.assertFalse((self.anchor / 'Atlas Omnia').exists())
        pairing_module.write_command_key(self.loc.key_dir, self.loc.anchor, 'moderation', 8670)
        before = self.sddls()
        self.assertTrue(location_module.doctor_report(self.loc)['ok'])
        self.assertEqual(self.sddls(), before)

    def test_old_state_moves_only_when_private(self):
        private_root = self.tmp / 'private-hermes'
        home = private_root / 'profiles' / 'moderation'
        home.mkdir(parents=True)
        loc = location_module.state_location(home, private_root, 'moderation', local_appdata_dir=self.anchor)
        old = PairingStore(loc.old_pairing_dir, root=private_root)
        old.create_code('moderation')
        new = PairingStore(loc.pairing_dir, root=loc.anchor)
        self.assertEqual(location_module.adopt_old_state(loc, new), 'imported')
        self.assertEqual(new.pending_profiles(), ['moderation'])
        self.assertFalse((loc.old_pairing_dir / 'pairing.json').exists())
        # The same old file under a Hermes root others can modify is ignored and left where it is.
        self.loc.old_pairing_dir.mkdir()
        (self.loc.old_pairing_dir / 'pairing.json').write_text('{"version":3,"pairings":[]}', encoding="utf-8")
        target = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        with self.assertLogs(location_module.log, 'WARNING'):
            self.assertEqual(location_module.adopt_old_state(self.loc, target), 'ignored')
        self.assertTrue((self.loc.old_pairing_dir / 'pairing.json').exists())


if __name__ == '__main__':
    unittest.main()
