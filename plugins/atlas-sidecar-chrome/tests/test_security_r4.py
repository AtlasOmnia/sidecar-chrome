# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Security round 4 regressions, plugin side (docs/SECURITY-DECISIONS-R4.md K1-K3).

Every refusal also asserts that nothing happened: no file read, written or deleted, no pairing stored,
no other pairing disturbed. Windows behaviour is mocked (ACL double) as in test_security_r3.
"""
import hashlib
import hmac
import itertools
import json
import os
from pathlib import Path
import random
import socket
import stat
import string
import tempfile
import unittest
from unittest import mock

from .helpers import (EXT, PORT, PairingStore, pair32_body, pair31_body, pair_body, pair_cred, plugin, request)
from .test_integration import BrokerBase
from .test_security_r2 import CountingKeys, VECTORS
from .test_security_r3 import run_windows
from .test_state_location import FOREIGN_MODIFY, WIDENED_HERMES_HOME, Applying, tree
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import location as location_module
from sidecar_chrome_test_plugin import pairing as pairing_module
from sidecar_chrome_test_plugin import proto3
from sidecar_chrome_test_plugin.pairing import (PairProtocolOutdated, ProfileDirMismatch, StateNotPrivate,
                                                read_command_key, write_command_key, write_private)

# FINAL-dev-critic2.md R4-01: two valid profile names whose round-3 folder names were identical.
COLLIDING = ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa117054', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa161491')


def hm(key, msg):
    return hmac.new(key, msg.encode('utf-8'), hashlib.sha256).hexdigest()


def sh(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def r3_slug(name):
    """The round-3 folder name (8 hex digits): what old folders on disk are called."""
    return __import__('re').sub(r'[^a-z0-9_-]', '_', name.lower())[:40] + '-' + sh(name)[:8]


def adversarial_names(count=4000, seed=4):
    rng = random.Random(seed)
    alphabet = string.ascii_letters + string.digits + '_.-'
    names = set(COLLIDING) | {'Work', 'work', 'WORK', 'work-104ab921', 'work.x', 'work_x', 'work-x', 'Work.X',
                              'con', 'CON', 'nul', 'a.', 'a_', 'a-', 'A.', 'default', 'Default'}
    prefix = 'a' * 40
    while len(names) < count:
        kind = rng.randrange(4)
        if kind == 0:     # share the first 40 readable characters (the R4-01 shape)
            tail = ''.join(rng.choice(alphabet) for _ in range(rng.randrange(1, 24)))
            name = prefix + tail
        elif kind == 1:   # case / punctuation variants of one stem
            stem = ''.join(rng.choice('wWoOrRkK') for _ in range(rng.randrange(1, 10)))
            name = stem + rng.choice(['', '.', '_', '-']) + rng.choice(['', 'x', 'X'])
        elif kind == 2:   # names that look like another profile's folder name
            other = ''.join(rng.choice(string.ascii_lowercase) for _ in range(6))
            name = other + '-' + sh(other.capitalize())[:rng.choice([8, 16, 63])]
        else:
            name = rng.choice(string.ascii_letters + string.digits) + ''.join(
                rng.choice(alphabet) for _ in range(rng.randrange(0, 63)))
        if pairing_module.valid_profile(name):
            names.add(name)
    return sorted(names)


def case_insensitive(path):
    probe = Path(path) / 'CaseProbe'
    probe.mkdir()
    try:
        return (Path(path) / 'caseprobe').exists()
    finally:
        probe.rmdir()


# --- K1: collision-free profile folders ---------------------------------------------------------------

class ProfileFolderNames(unittest.TestCase):
    def test_reviewer_collision_is_two_folders(self):
        a, b = COLLIDING
        self.assertEqual(r3_slug(a), r3_slug(b))   # the R4-01 counterexample, on round-3 names
        self.assertNotEqual(location_module.profile_slug(a), location_module.profile_slug(b))
        self.assertNotEqual(location_module.profile_slug(a).lower(), location_module.profile_slug(b).lower())

    def test_folder_name_is_readable_part_plus_the_full_sha256(self):
        for name in ('Work', COLLIDING[0], 'CON', 'a.'):
            slug = location_module.profile_slug(name)
            self.assertRegex(slug, r'^[a-z0-9_][a-z0-9_-]{0,15}-[0-9a-f]{64}$')
            self.assertEqual(slug[-64:], sh(name))
            self.assertLessEqual(len(slug), 16 + 1 + 64)   # 16, not 40: Windows MAX_PATH (docs/architecture.md)

    def test_generated_adversarial_names_never_share_a_folder(self):
        names = adversarial_names()
        self.assertGreaterEqual(len(names), 4000)
        slugs = [location_module.profile_slug(n) for n in names]
        # Distinct even where the file system ignores case (Windows, default macOS).
        self.assertEqual(len({s.casefold() for s in slugs}), len(names))
        # ... and no new folder name is any profile's round-3 or pre-round-3 name.
        old = {r3_slug(n).casefold() for n in names} | {location_module.legacy_profile_slug(n).casefold() for n in names}
        self.assertFalse({s.casefold() for s in slugs} & old)
        with tempfile.TemporaryDirectory() as tmp:
            dirs = set()
            for name in names[:300]:
                loc = location_module.state_location(Path(tmp) / name, Path(tmp), name, windows=True,
                                                     local_appdata_dir=Path(tmp) / 'lad')
                dirs.add(str(loc.key_dir).casefold())
                dirs.add(str(loc.screenshots_dir).casefold())
            self.assertEqual(len(dirs), 600)

    def test_real_case_insensitive_file_system_keeps_case_variants_apart(self):
        with tempfile.TemporaryDirectory() as tmp:
            if not case_insensitive(tmp):
                self.skipTest('the scratch file system is case-sensitive (covered by the casefold checks)')
            root = Path(tmp)
            os.chmod(root, 0o700)
            names = ['Work', 'work', 'WORK', 'wOrK'] + list(COLLIDING)
            keys = {}
            for name in names:
                directory = root / 'profiles' / location_module.profile_slug(name)
                keys[name] = write_command_key(directory, root, name, 8670)
            self.assertEqual(len(list((root / 'profiles').iterdir())), len(names))
            for name in names:
                directory = root / 'profiles' / location_module.profile_slug(name)
                self.assertEqual(read_command_key(directory, root, name), (keys[name], 8670))
                self.assertEqual((directory / 'profile-name').read_text(encoding='utf-8'), name)


@unittest.skipIf(os.name == 'nt', 'POSIX permissions')
class ProfileNameRecord(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        os.chmod(self.root, 0o700)
        self.dir = self.root / 'profiles' / 'shared'

    def test_first_write_creates_a_private_record_with_the_exact_name(self):
        key = write_command_key(self.dir, self.root, COLLIDING[0], 8670)
        record = self.dir / 'profile-name'
        self.assertEqual(record.read_bytes(), COLLIDING[0].encode('utf-8'))
        self.assertEqual(stat.S_IMODE(os.lstat(record).st_mode), 0o600)
        self.assertEqual(read_command_key(self.dir, self.root, COLLIDING[0]), (key, 8670))
        write_command_key(self.dir, self.root, COLLIDING[0], 8671)   # a later start keeps the same record
        self.assertEqual(record.read_bytes(), COLLIDING[0].encode('utf-8'))

    def plant_other(self):
        """The folder belongs to COLLIDING[0]; a key file for COLLIDING[1] was put in it (a collision)."""
        write_command_key(self.dir, self.root, COLLIDING[0], 8670)
        write_private(self.dir / ('command-' + COLLIDING[1] + '.key'),
                      json.dumps({'key': 'k' * 43, 'port': 8670, 'profile': COLLIDING[1]}), self.root)
        return tree(self.root)

    def test_mismatched_record_refuses_every_read_and_write(self):
        before = self.plant_other()
        reads = []
        real = pairing_module.read_private

        def spy(path, root):
            reads.append(Path(path).name)
            return real(path, root)
        with mock.patch.object(pairing_module, 'read_private', spy):
            with self.assertLogs(pairing_module.log, 'WARNING') as logs:
                self.assertEqual(read_command_key(self.dir, self.root, COLLIDING[1]), (None, None))
            self.assertEqual(logs.output, ['WARNING:%s:%s' % (pairing_module.log.name, pairing_module.PROFILE_DIR_REFUSED)])
            self.assertNotIn('command-' + COLLIDING[1] + '.key', reads)   # the key file is never opened
            with self.assertLogs(pairing_module.log, 'WARNING'), self.assertRaises(ProfileDirMismatch):
                write_command_key(self.dir, self.root, COLLIDING[1], 9999)
            with self.assertLogs(pairing_module.log, 'WARNING'):
                pairing_module.drop_command_key(self.dir, self.root, COLLIDING[1], 'k' * 43)
        self.assertTrue(issubclass(ProfileDirMismatch, StateNotPrivate))   # every existing refusal path applies
        self.assertEqual(tree(self.root), before)

    def test_screenshot_into_another_profiles_folder_is_refused(self):
        before = self.plant_other()
        value = {'ok': True, 'data': {'dataUrl': 'data:image/png;base64,iVBORw0KGgoAAAA='}}
        with self.assertLogs(pairing_module.log, 'WARNING'), self.assertRaises(ProfileDirMismatch):
            plugin._screenshot(value, self.dir / 'screenshots', self.root, profile=COLLIDING[1])
        self.assertEqual(tree(self.root), before)
        path = json.loads(plugin._screenshot(value, self.dir / 'screenshots', self.root,
                                             profile=COLLIDING[0])['text_summary'])['path']
        self.assertTrue(Path(path).is_file())

    def test_a_folder_without_a_record_is_not_read(self):
        write_private(self.dir / 'command-work.key', json.dumps({'key': 'k' * 43, 'port': 8670, 'profile': 'work'}),
                      self.root)
        before = tree(self.root)
        with self.assertLogs(pairing_module.log, 'WARNING'):
            self.assertEqual(read_command_key(self.dir, self.root, 'work'), (None, None))
        self.assertEqual(tree(self.root), before)   # a read never creates the record

    def test_record_that_is_not_private_or_is_a_link_is_refused(self):
        key = write_command_key(self.dir, self.root, 'work', 8670)
        record = self.dir / 'profile-name'
        os.chmod(record, 0o644)
        with self.assertLogs(pairing_module.log, 'WARNING'):
            self.assertEqual(read_command_key(self.dir, self.root, 'work'), (None, None))
        os.chmod(record, 0o600)
        self.assertEqual(read_command_key(self.dir, self.root, 'work'), (key, 8670))
        target = self.root / 'elsewhere'
        target.write_text('work', encoding="utf-8")
        os.chmod(target, 0o600)
        record.unlink()
        record.symlink_to(target)
        with self.assertLogs(pairing_module.log, 'WARNING'):
            self.assertEqual(read_command_key(self.dir, self.root, 'work'), (None, None))
        with self.assertRaises(StateNotPrivate):
            write_command_key(self.dir, self.root, 'work', 8670)

    def test_record_differing_only_in_case_or_whitespace_is_a_mismatch(self):
        for name, other in (('Work', 'work'), ('work', 'work\n'), ('work', 'WORK')):
            with self.subTest(name=name, other=other):
                directory = self.root / 'case' / sh(name + other)[:8]
                write_private(directory / 'profile-name', other, self.root)
                with self.assertLogs(pairing_module.log, 'WARNING'), self.assertRaises(ProfileDirMismatch):
                    write_command_key(directory, self.root, name, 8670)
                self.assertEqual(sorted(p.name for p in directory.iterdir()), ['profile-name'])

    def test_case_insensitive_alias_of_one_folder_fails_closed(self):
        """Simulates a case-insensitive file system resolving two names to one folder: the second profile to
        open it sees the first one's record and touches nothing."""
        key = write_command_key(self.dir, self.root, 'Work', 8670)
        before = tree(self.root)
        with self.assertLogs(pairing_module.log, 'WARNING'), self.assertRaises(ProfileDirMismatch):
            write_command_key(self.dir, self.root, 'work', 8670)
        with self.assertLogs(pairing_module.log, 'WARNING'):
            self.assertEqual(read_command_key(self.dir, self.root, 'work'), (None, None))
        self.assertEqual(tree(self.root), before)
        self.assertEqual(read_command_key(self.dir, self.root, 'Work'), (key, 8670))

    def test_gateway_attach_into_a_foreign_folder_writes_no_key(self):
        write_command_key(self.dir, self.root, 'owner', 8670)
        before = tree(self.dir)
        from sidecar_chrome_test_plugin.hub import Hub
        hub = Hub(self.root / 'state', 0)
        try:
            with self.assertLogs(level='WARNING'):
                attachment = hub.attach('intruder', key_dir=self.dir)
            self.assertIsNotNone(attachment.key_error)
            self.assertEqual(tree(self.dir), before)
        finally:
            hub.detach(attachment)


class OldProfileFolders(unittest.TestCase):
    """K1 adoption of round-3 (8-hex) and pre-round-3 folders: only under the B1 rules AND only when the
    name derivable from the folder (its record or its one command key file) is exactly this profile."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / 'hermes'
        self.root.mkdir()
        self.anchor = self.tmp / 'lad'
        self.anchor.mkdir()
        self.security = Applying()

    def location(self, profile):
        return location_module.state_location(self.root / 'profiles' / profile, self.root, profile, windows=True,
                                              local_appdata_dir=self.anchor)

    def plant(self, loc, folder, keys, shots=('a' * 32 + '.png',)):
        old = loc.base / 'profiles' / folder
        run_windows(self.security, lambda: pairing_module.secure_dir(old, loc.anchor))
        for name in keys:
            run_windows(self.security, lambda: write_private(old / ('command-' + name + '.key'), '{}', loc.anchor))
        for shot in shots:
            run_windows(self.security, lambda: write_private(old / 'screenshots' / shot, b'\x89PNG', loc.anchor))
        return old

    def adopt(self, loc, security=None):
        return run_windows(security or self.security, lambda: location_module.adopt_old_profile_dir(loc))

    def test_round3_folder_whose_key_names_this_profile_is_adopted(self):
        loc = self.location('Work')
        old = self.plant(loc, r3_slug('Work'), ['Work'])
        self.assertEqual(self.adopt(loc), 'moved')
        self.assertTrue((loc.screenshots_dir / ('a' * 32 + '.png')).is_file())
        self.assertEqual((loc.key_dir / 'profile-name').read_text(encoding='utf-8'), 'Work')
        self.assertFalse(old.exists())
        self.assertEqual(self.adopt(loc), 'none')

    def test_pre_round3_folder_whose_key_names_this_profile_is_adopted(self):
        loc = self.location('moderation')
        old = self.plant(loc, 'moderation', ['moderation'])
        self.assertEqual(self.adopt(loc), 'moved')
        self.assertTrue((loc.screenshots_dir / ('a' * 32 + '.png')).is_file())
        self.assertFalse(old.exists())

    def test_colliding_round3_folder_of_the_other_profile_is_ignored(self):
        mine, other = COLLIDING
        loc = self.location(mine)
        self.plant(loc, r3_slug(mine), [other])    # the shared round-3 folder was used by the other name
        before = tree(loc.base)
        with self.assertLogs(location_module.log, 'WARNING') as logs:
            self.assertEqual(self.adopt(loc), 'ignored')
        self.assertEqual(logs.output, ['WARNING:%s:%s' % (location_module.log.name, location_module.OLD_PROFILE_AMBIGUOUS)])
        self.assertEqual(tree(loc.base), before)
        self.assertFalse(loc.key_dir.exists())

    def test_round3_folder_holding_both_colliding_keys_is_ambiguous(self):
        loc = self.location(COLLIDING[0])
        self.plant(loc, r3_slug(COLLIDING[0]), list(COLLIDING))
        before = tree(loc.base)
        with self.assertLogs(location_module.log, 'WARNING'):
            self.assertEqual(self.adopt(loc), 'ignored')
        self.assertEqual(tree(loc.base), before)

    def test_folder_with_no_derivable_name_is_ambiguous(self):
        loc = self.location('Work')
        for keys in ([], ['work'], ['WORK']):   # no key; keys that differ only in case are another name
            with self.subTest(keys=keys):
                old = self.plant(loc, r3_slug('Work'), keys)
                before = tree(loc.base)
                with self.assertLogs(location_module.log, 'WARNING'):
                    self.assertEqual(self.adopt(loc), 'ignored')
                self.assertEqual(tree(loc.base), before)
                for path in sorted(old.rglob('*'), reverse=True):
                    path.rmdir() if path.is_dir() else path.unlink()
                old.rmdir()

    def test_folder_with_a_record_naming_another_profile_is_ignored(self):
        loc = self.location('Work')
        old = self.plant(loc, r3_slug('Work'), ['Work'])
        run_windows(self.security, lambda: write_private(old / 'profile-name', 'work', loc.anchor))
        before = tree(loc.base)
        with self.assertLogs(location_module.log, 'WARNING'):
            self.assertEqual(self.adopt(loc), 'ignored')
        self.assertEqual(tree(loc.base), before)

    def test_old_folder_that_is_not_private_is_still_left_as_found(self):
        loc = self.location('Work')
        old = self.plant(loc, r3_slug('Work'), ['Work'])
        before = tree(loc.base)
        for acls in ({old.name: FOREIGN_MODIFY}, {'screenshots': FOREIGN_MODIFY}, {'command-Work.key': FOREIGN_MODIFY}):
            with self.subTest(acls=acls), self.assertLogs(location_module.log, 'WARNING'):
                self.assertEqual(self.adopt(loc, Applying(acls)), 'ignored')
            self.assertEqual(tree(loc.base), before)

    def test_new_folder_with_a_mismatched_record_takes_nothing(self):
        loc = self.location('Work')
        self.plant(loc, r3_slug('Work'), ['Work'])
        run_windows(self.security, lambda: write_private(loc.key_dir / 'profile-name', 'Other', loc.anchor))
        before = tree(loc.base)
        with self.assertLogs(level='WARNING'):
            self.assertEqual(self.adopt(loc), 'ignored')
        self.assertEqual(tree(loc.base), before)


# --- K2: protocol 3.3 pairing --------------------------------------------------------------------------

class Vectors33(unittest.TestCase):
    """docs/protocol3-vectors.json 'pair33', recomputed independently of proto3, then against proto3."""

    def setUp(self):
        self.v = json.loads(VECTORS.read_text(encoding='utf-8'))
        self.p = self.v['pair33']

    def test_pair33_recomputed(self):
        p = self.p
        self.assertEqual(p['profile'], 'main')
        self.assertEqual(p['salt_utf8'], 'sidecar-chrome/pair|%s|%s' % (p['extensionId'], p['nc']))
        pk = hashlib.pbkdf2_hmac('sha256', p['code'].encode(), p['salt_utf8'].encode(), 600000, 32)
        self.assertEqual(pk.hex(), p['pk_hex'])
        self.assertEqual(p['pk_hex'], self.v['pair32']['pk_hex'])
        self.assertEqual((p['label_sha256'], p['chromeProfile_sha256'], p['profile_sha256']),
                         (sh(p['label']), sh(p['chromeProfile']), sh(p['profile'])))
        self.assertNotEqual(p['label'].encode('utf-8'), p['label'].encode('latin-1', 'replace'))   # non-ASCII on purpose
        self.assertEqual(p['mac_msg'], 'pair|%s|%s|%s|%s|%s' % (p['extensionId'], p['nc'], p['port'], sh(p['label']),
                                                                sh(p['chromeProfile'])))
        self.assertEqual(p['mac'], hm(pk, p['mac_msg']))
        self.assertEqual(p['proof_msg'], 'pair-ok|%s|%s|%s|%s|%s|%s' % (p['nc'], p['ns'], p['port'], p['pairing'],
                                                                       sh(p['profile']), sh(p['label'])))
        self.assertEqual(p['proof'], hm(pk, p['proof_msg']))
        self.assertEqual(p['t_msg'], 'pair-key|%s|%s|%s|%s' % (p['nc'], p['ns'], p['port'], p['pairing']))
        self.assertEqual((p['t'], p['k_hex']), (hm(pk, p['t_msg']), hm(p['t'].encode(), 'sidecar-chrome/k1')))
        self.assertEqual(p['request_body'], {'extensionId': p['extensionId'], 'nc': p['nc'], 'mac': p['mac'],
                                             'label': p['label'], 'chromeProfile': p['chromeProfile']})
        self.assertEqual(p['response_body'], {'pairing': p['pairing'], 'profile': p['profile'], 'label': p['label'],
                                              'ns': p['ns'], 'proof': p['proof']})
        a = p['absent']
        self.assertEqual(a['empty_sha256'], sh(''))
        self.assertEqual(a['mac_msg'], 'pair|%s|%s|%s|%s|%s' % (p['extensionId'], p['nc'], p['port'], sh(''), sh('')))
        self.assertEqual(a['mac'], hm(pk, a['mac_msg']))
        self.assertEqual(a['proof_msg'], 'pair-ok|%s|%s|%s|%s|%s|%s' % (p['nc'], p['ns'], p['port'], p['pairing'],
                                                                       sh(p['profile']), sh('Chrome')))
        self.assertEqual(a['proof'], hm(pk, a['proof_msg']))
        # The same values through the plugin's own functions and the test client.
        self.assertEqual(proto3.pair_mac(pk, p['extensionId'], p['nc'], int(p['port']), p['label'], p['chromeProfile']), p['mac'])
        self.assertEqual(proto3.pair_mac(pk, p['extensionId'], p['nc'], p['port'], None, None), a['mac'])
        self.assertEqual(proto3.pair_proof(pk, p['nc'], p['ns'], int(p['port']), p['pairing'], p['profile'], p['label']),
                         p['proof'])
        self.assertEqual(proto3.pair_token(pk, p['nc'], p['ns'], int(p['port']), p['pairing']), p['t'])
        self.assertEqual(pair_body(p['code'], p['extensionId'], p['nc'], port=int(p['port']), label=p['label'],
                                   chromeProfile=p['chromeProfile']), p['request_body'])
        self.assertEqual(pair_body(p['code'], p['extensionId'], p['nc'], port=int(p['port'])), a['request_body'])
        self.assertEqual(pair_cred(p['code'], p['request_body'], p['response_body'], int(p['port'])).k.hex(), p['k_hex'])
        self.assertEqual(pair_cred(p['code'], a['request_body'], a['response_body'], int(p['port'])).k.hex(), p['k_hex'])

    def test_pair33_negatives(self):
        p, n = self.p, self.p['negative']
        pk = bytes.fromhex(p['pk_hex'])
        self.assertEqual(n['mac_pair32'], hm(pk, 'pair|%s|%s|%s' % (p['extensionId'], p['nc'], p['port'])))
        self.assertEqual(n['mac_pair32'], self.v['pair32']['mac'])
        self.assertEqual(n['mac_pair31'], hm(pk, 'pair|%s|%s' % (p['extensionId'], p['nc'])))
        self.assertEqual(n['mac_other_port_9999'], hm(pk, 'pair|%s|%s|9999|%s|%s' % (
            p['extensionId'], p['nc'], sh(p['label']), sh(p['chromeProfile']))))
        self.assertEqual(n['proof_pair32'], self.v['pair32']['proof'])
        self.assertEqual(n['proof_other_profile_default'], hm(pk, 'pair-ok|%s|%s|%s|%s|%s|%s' % (
            p['nc'], p['ns'], p['port'], p['pairing'], sh('default'), sh(p['label']))))
        self.assertEqual(n['proof_unstretched'], hm(p['code'].encode(), p['proof_msg']))
        for key in ('request_label_swapped', 'request_chrome_profile_swapped', 'request_label_dropped'):
            self.assertEqual(n[key]['mac'], p['mac'])
            self.assertNotEqual(n[key], p['request_body'])
        values = [n[k] for k in ('mac_pair32', 'mac_pair31', 'mac_other_port_9999', 'proof_pair32', 'proof_other_pairing',
                                 'proof_other_profile_default', 'proof_other_port_9999', 'proof_unstretched')]
        self.assertEqual(len(set(values)), len(values))
        self.assertFalse(set(values) & {p['mac'], p['proof'], p['absent']['mac'], p['absent']['proof']})
        for key in ('response_other_profile', 'response_other_label', 'response_with_token'):
            with self.subTest(key=key), self.assertRaises(AssertionError):   # what a 3.3 panel does with it
                pair_cred(p['code'], p['request_body'], n[key], int(p['port']))
        self.assertEqual(n['nc_reuse'], {'request_body': 'same as pair33.request_body', 'first': 200, 'second': 401,
                                         'second_after_failed_first': 401, 'after_restart': 401})

    def test_interface_documents_33(self):
        v = self.v
        iface = v['interface']['pair_request']
        self.assertIn('sha256hex(label)', iface['body']['mac'])
        self.assertIn('sha256hex(chromeProfile)', iface['body']['mac'])
        self.assertIn('3.2 form', iface['protocol31'])
        self.assertIn('426', iface['protocol31'])
        self.assertIn('nc', iface['single_use'])
        self.assertIn('broker start voids every pending code', iface['single_use'])   # I4: void at start
        self.assertNotIn('across broker restarts', json.dumps(v['pair33']) + iface['single_use'])
        self.assertIn('sha256hex(profile)', v['interface']['pair_response_200']['proof'])
        self.assertTrue(v['pair32']['_doc'].startswith('LEGACY'))
        self.assertIn('LEGACY', v['pair31']['_doc'])
        self.assertIn('pair33', v['_doc'])


class StorePairing33(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = [1000]
        self.store = PairingStore(self.tmp.name, lambda: self.now[0])

    def state(self):
        return json.loads(self.store.path.read_text(encoding="utf-8"))

    def test_label_and_chrome_profile_are_bound_into_the_request(self):
        code = self.store.create_code('test')
        good = pair_body(code, port=PORT, label='Work', chromeProfile='me@example.test')
        for label, chrome in (('Home', 'me@example.test'), ('Work', 'you@example.test'), (None, 'me@example.test'),
                              ('Work', None)):
            with self.subTest(label=label, chrome=chrome):
                signed = pair_body(code, port=PORT, label='Work', chromeProfile='me@example.test')   # fresh nc
                self.assertIsNone(self.store.pair(EXT, signed['nc'], signed['mac'], label, chrome, port=PORT))
        self.assertEqual(self.store.entries(), [])
        result = self.store.pair(EXT, good['nc'], good['mac'], 'Work', 'me@example.test', port=PORT)
        self.assertEqual((result['label'], result['profile']), ('Work', 'test'))
        cred = pair_cred(code, good, result, PORT)
        self.assertEqual(self.store.get(result['pairing'])['k'], cred.k)

    def test_proof_binds_the_answered_profile_and_label(self):
        code = self.store.create_code('test', 'From Hermes')
        body = pair_body(code, port=PORT)                    # no label: the broker chooses one
        result = self.store.pair(EXT, body['nc'], body['mac'], port=PORT)
        self.assertEqual(result['label'], 'From Hermes')
        pair_cred(code, body, result, PORT)
        for field, value in (('profile', 'default'), ('label', 'Chrome')):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                pair_cred(code, body, dict(result, **{field: value}), PORT)

    def test_32_and_31_requests_raise_outdated_and_store_no_pairing(self):
        code = self.store.create_code('test')
        for body in (pair32_body(code, port=PORT), pair31_body(code)):
            with self.subTest(mac=body['mac']), self.assertRaises(PairProtocolOutdated):
                self.store.pair(EXT, body['nc'], body['mac'], port=PORT)
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])
        good = pair_body(code, port=PORT)
        self.assertIsNotNone(self.store.pair(EXT, good['nc'], good['mac'], port=PORT))

    def test_a_reused_nc_is_refused_even_with_the_right_mac(self):
        code = self.store.create_code('test')
        wrong = pair_body('ZZZZ-ZZZZ-ZZZZ' if code != 'ZZZZ-ZZZZ-ZZZZ' else 'YYYY-YYYY-YYYY', port=PORT)
        self.assertIsNone(self.store.pair(EXT, wrong['nc'], wrong['mac'], port=PORT))
        self.assertEqual(self.state()['pending']['test']['seen'], [wrong['nc']])
        # A correct request that reuses the failed request's nc never pairs.
        same_nc = pair_body(code, nc=wrong['nc'], port=PORT)
        self.assertIsNone(self.store.pair(EXT, same_nc['nc'], same_nc['mac'], port=PORT))
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])
        good = pair_body(code, port=PORT)
        self.assertIsNotNone(self.store.pair(EXT, good['nc'], good['mac'], port=PORT))
        self.assertEqual(self.store.pending_profiles(), [])

    def test_void_pending_drops_every_code_and_writes_only_when_needed(self):
        self.assertEqual(self.store.void_pending(), 0)
        self.assertFalse(self.store.path.exists())          # no file: nothing created
        code = self.store.create_code('test')
        self.store.create_code('other')
        body = pair32_body(code, port=PORT)       # an outdated panel's request: 426, nc recorded
        with self.assertRaises(PairProtocolOutdated):
            self.store.pair(EXT, body['nc'], body['mac'], port=PORT)
        self.assertEqual(self.store.void_pending(), 2)
        self.assertEqual(self.state()['pending'], {})
        before = self.store.path.read_bytes()
        self.assertEqual(self.store.void_pending(), 0)
        self.assertEqual(self.store.path.read_bytes(), before)   # nothing pending: no write
        for again in (pair_body(code, nc=body['nc'], port=PORT), pair_body(code, port=PORT)):
            self.assertIsNone(self.store.pair(EXT, again['nc'], again['mac'], port=PORT))
        self.assertEqual((self.store.entries(), self.store.pending_profiles()), ([], []))

    def test_a_used_code_accepts_no_further_request(self):
        code = self.store.create_code('test')
        body = pair_body(code, port=PORT, label='Work')
        self.assertIsNotNone(self.store.pair(EXT, body['nc'], body['mac'], 'Work', port=PORT))
        before = self.store.path.read_bytes()
        for again in (body, pair_body(code, port=PORT, label='Work'), pair_body(code, port=PORT)):
            self.assertIsNone(self.store.pair(EXT, again['nc'], again['mac'], again.get('label'), port=PORT))
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(len(self.store.entries()), 1)

    def test_seen_list_is_bounded_and_a_full_code_refuses_new_requests(self):
        code = self.store.create_code('test')
        value = self.state()
        value['pending']['test']['seen'] = [proto3.new_nonce() for _ in range(pairing_module.MAX_SEEN_NC)]
        pairing_module.write_private(self.store.path, json.dumps(value), self.store.root)
        good = pair_body(code, port=PORT)
        before = self.store.path.read_bytes()
        self.assertIsNone(self.store.pair(EXT, good['nc'], good['mac'], port=PORT))
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(self.store.pending_profiles(), ['test'])

    def test_malformed_seen_entries_are_dropped_on_read(self):
        self.store.create_code('test')
        value = self.state()
        value['pending']['test']['seen'] = ['short', 5, None, proto3.new_nonce()]
        pairing_module.write_private(self.store.path, json.dumps(value), self.store.root)
        self.assertEqual(len(pairing_module._normalize(value)['pending']['test']['seen']), 1)
        value['pending']['test']['seen'] = 'not a list'
        self.assertEqual(pairing_module._normalize(value)['pending']['test']['seen'], [])

    def test_no_live_code_writes_nothing(self):
        body = pair_body('ABCD-EFGH-JK23', port=PORT)
        self.assertIsNone(self.store.pair(EXT, body['nc'], body['mac'], port=PORT))
        self.assertFalse(self.store.path.exists())

    def test_malformed_label_or_chrome_profile_is_a_plain_failure(self):
        code = self.store.create_code('test')
        before = self.store.path.read_bytes()
        for label, chrome in ((5, None), (None, 5), ('', None), (None, 'x' * 321), (None, 'a\nb')):
            with self.subTest(label=label, chrome=chrome):
                body = pair_body(code, port=PORT)
                self.assertIsNone(self.store.pair(EXT, body['nc'], body['mac'], label, chrome, port=PORT))
        self.assertEqual(self.store.path.read_bytes(), before)   # malformed: no nc recorded

    def test_every_live_code_records_the_nc(self):
        a, b = self.store.create_code('one'), self.store.create_code('two')
        body = pair_body(a, port=PORT)
        replay_for_b = pair_body(b, nc=body['nc'], port=PORT)
        self.assertIsNotNone(self.store.pair(EXT, body['nc'], body['mac'], port=PORT))
        self.assertEqual(self.state()['pending']['two']['seen'], [body['nc']])
        self.assertIsNone(self.store.pair(EXT, replay_for_b['nc'], replay_for_b['mac'], port=PORT))


class PairEndpoint33(BrokerBase):
    def setUp(self):
        super().setUp()
        self.keys = None

    def test_captured_request_with_rewritten_label_or_profile_fails(self):
        """F4-01: the captured request replayed with a rewritten label cannot create or revoke a pairing."""
        victim = self.pair(label='Home')
        code = self.store.create_code('test')
        body = pair_body(code, port=self.port, label='Work', chromeProfile='me@example.test')
        before = self.store.entries()
        for rewritten in (dict(body, label='Home'), dict(body, label='Chrome (2)'), dict(body, chromeProfile='x'),
                          {k: v for k, v in body.items() if k != 'label'}):
            status, headers, raw = request(self.port, '/v1/pair', rewritten)
            self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))
            self.assertNotIn('X-Sidecar-Proof', headers)
        self.assertEqual(self.store.entries(), before)
        self.assertEqual(request(self.port, '/v1/status', token=victim)[0], 200)   # "Home" not revoked
        # The rewritten copies used the request's nc, so the original is now spent too (K2: one nc, one try);
        # the code itself stays pending and a fresh request from the panel pairs, exactly once.
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))
        self.assertEqual(self.store.pending_profiles(), ['test'])
        body = pair_body(code, port=self.port, label='Work', chromeProfile='me@example.test')
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual(status, 200, raw)
        value = json.loads(raw)
        self.assertEqual((value['label'], value['profile']), ('Work', 'test'))
        pair_cred(code, body, value, self.port)
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))

    def test_replayed_request_after_a_failure_and_a_restart_is_refused(self):
        code = self.store.create_code('test')
        body = pair_body(code, port=self.port, label='Work')
        self.store.pair(EXT, body['nc'], 'f' * 64, 'Work', port=self.port)   # the broker saw this nc (wrong MAC)
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])

    def restart_broker(self):
        """Stop this broker and start a new one on the same port and store (a gateway restart)."""
        self.broker.close()
        restarted = broker_module.Broker(self.store, port=self.port, hub=self.hub)
        restarted.start()
        self.addCleanup(restarted.close)
        restarted.monotonic = itertools.count(0, 10).__next__
        return restarted

    def test_request_captured_while_the_broker_was_down_is_refused_after_it_starts(self):
        """Coordinator decision (R4 follow-up): a broker start voids every pending code. The panel's request,
        captured by a program holding the port while the broker was down, is replayed after the broker is back:
        401, nothing stored, no other pairing disturbed, and the user's next code pairs."""
        home = self.pair(label='Home')
        code = self.store.create_code('test', 'Work')
        self.store.create_code('other')
        self.assertEqual(self.store.pending_profiles(), ['other', 'test'])
        captured = pair_body(code, port=self.port, label='Work', chromeProfile='me@example.test')
        self.broker = self.restart_broker()
        self.assertEqual(self.store.pending_profiles(), [])
        before = self.store.path.read_bytes()
        for body in (captured, pair_body(code, port=self.port, label='Work')):   # the replay, then a fresh nc
            status, headers, raw = request(self.port, '/v1/pair', body)
            self.assertEqual((status, json.loads(raw)), (401, {'error': {'code': 'pair_failed'}}))
            self.assertNotIn('X-Sidecar-Proof', headers)
        self.assertEqual(self.store.path.read_bytes(), before)              # nothing stored, no nc recorded
        self.assertEqual([e['label'] for e in self.store.entries()], ['Home'])
        self.assertEqual(request(self.port, '/v1/status', token=home)[0], 200)
        fresh = self.store.create_code('test')                              # /sidecar-chrome pair again
        body = pair_body(fresh, port=self.port, label='Work')
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual(status, 200, raw)
        pair_cred(fresh, body, json.loads(raw), self.port)

    def test_a_broker_that_cannot_take_the_port_voids_nothing(self):
        code = self.store.create_code('test')
        before = self.store.path.read_bytes()
        second = broker_module.Broker(self.store, port=self.port, hub=self.hub)   # the port is in use
        with self.assertRaises(OSError):
            second.start()
        second.close()
        self.assertEqual(self.store.path.read_bytes(), before)
        body = pair_body(code, port=self.port)
        self.assertEqual(request(self.port, '/v1/pair', body)[0], 200)

    def test_a_broker_that_cannot_void_codes_does_not_start(self):
        self.store.create_code('test')
        self.broker.close()
        restarted = broker_module.Broker(self.store, port=self.port, hub=self.hub)
        with mock.patch.object(self.store, 'void_pending', side_effect=StateNotPrivate('x')), \
                self.assertRaises(StateNotPrivate):
            restarted.start()
        self.assertFalse(restarted.running())
        restarted.close()
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=1).close()
        self.assertEqual(self.store.pending_profiles(), ['test'])

    def test_32_request_answers_update_extension(self):
        code = self.store.create_code('test')
        status, headers, raw = request(self.port, '/v1/pair', pair32_body(code, port=self.port, label='Work'))
        self.assertEqual((status, json.loads(raw)), (426, {'error': {'code': 'update_extension'}}))
        self.assertNotIn('X-Sidecar-Proof', headers)
        self.assertEqual(self.store.entries(), [])
        self.assertEqual(self.store.pending_profiles(), ['test'])
        self.assertEqual(request(self.port, '/v1/pair', pair_body(code, port=self.port, label='Work'))[0], 200)

    def test_chrome_profile_shape_is_checked_before_any_work(self):
        code = self.store.create_code('test')
        bodies = []
        for bad in ('x' * 321, 'a\nb', '\x00', 5, ['x']):
            body = pair_body(code, port=self.port, chromeProfile='x')
            body['chromeProfile'] = bad
            bodies.append(body)
        ok = pair_body(code, port=self.port, chromeProfile='x' * 320)
        keys = CountingKeys(self)   # counts broker-side PBKDF2 only (the bodies are built above)
        for body in bodies:
            self.assertEqual(request(self.port, '/v1/pair', body)[0], 401)
        self.assertEqual(keys.calls, 0)
        self.assertEqual(self.broker._pair_buckets, {})
        self.assertEqual(request(self.port, '/v1/pair', ok)[0], 200)


# --- K3: doctor and old-location wording ----------------------------------------------------------------

class OldStateWording(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / 'hermes'
        self.home = self.root / 'profiles' / 'moderation'
        self.home.mkdir(parents=True)
        self.anchor = self.tmp / 'lad'
        self.anchor.mkdir()
        self.loc = location_module.state_location(self.home, self.root, 'moderation', windows=True,
                                                  local_appdata_dir=self.anchor)

    def old(self, security):
        old = PairingStore(self.loc.old_pairing_dir, root=self.root)
        run_windows(security, lambda: old.create_code('moderation'))

    def text(self, security):
        with mock.patch.object(location_module, '_security', lambda: (security, None)):
            report = run_windows(security, lambda: location_module.doctor_report(self.loc))
        return report, location_module.doctor_text(report)

    def test_no_message_says_anything_moves(self):
        security = Applying()
        self.old(security)
        report, text = self.text(security)
        self.assertEqual(report['oldState']['status'], 'importable')
        self.assertNotIn('move', text.lower())
        self.assertIn('copies', text)
        self.assertIn('deletes the old file', text)
        new = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        run_windows(security, lambda: new.create_code('default'))
        report, text = self.text(security)
        self.assertEqual(report['oldState']['status'], 'kept')
        self.assertNotIn('move', text.lower())
        self.assertIn('stays', text)
        self.assertIn('still holds pairing keys', text)
        self.assertIn('delete it', text)
        with self.assertLogs(location_module.log, 'WARNING') as logs:
            self.assertEqual(run_windows(security, lambda: location_module.adopt_old_state(self.loc, new)), 'kept')
        self.assertEqual(logs.output, ['WARNING:%s:%s' % (location_module.log.name, location_module.OLD_STATE_KEPT)])
        self.assertTrue((self.loc.old_pairing_dir / 'pairing.json').exists())

    def test_ignored_old_state_says_it_stays_and_may_hold_keys(self):
        self.old(Applying())
        report, text = self.text(Applying({'hermes': WIDENED_HERMES_HOME}))
        self.assertTrue(report['oldState']['status'].startswith('ignored: '))
        self.assertNotIn('move', text.lower())
        self.assertIn('stays', text)
        self.assertIn('Pair again', text)

    def test_import_log_line_names_what_happened(self):
        security = Applying()
        self.old(security)
        new = PairingStore(self.loc.pairing_dir, root=self.loc.anchor)
        with self.assertLogs(location_module.log, 'INFO') as logs:
            self.assertEqual(run_windows(security, lambda: location_module.adopt_old_state(self.loc, new)), 'imported')
        self.assertTrue(all('move' not in line for line in logs.output), logs.output)
        self.assertFalse((self.loc.old_pairing_dir / 'pairing.json').exists())


if __name__ == '__main__':
    unittest.main()
