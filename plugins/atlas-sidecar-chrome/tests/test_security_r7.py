# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R7 pairing-file damage must fail closed, diagnose, and never replace the file."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from .helpers import PairingStore, plugin
from sidecar_chrome_test_plugin import pairing, location

class R7PairingDiagnostics(unittest.TestCase):
    def test_invalid_files_fail_closed_and_doctor_names_file_without_writes(self):
        for data in [b'{broken', b'{}\xff', b'x' * (4*1024*1024+1), b'[]', b'null']:
            with self.subTest(kind=data[:10]), tempfile.TemporaryDirectory() as tmp:
                home=Path(tmp);home.chmod(0o700)
                loc=location.state_location(home,home,'default',windows=(os.name == 'nt'),local_appdata_dir=home)
                pairing.secure_dir(loc.pairing_dir,loc.anchor)
                path=loc.pairing_file;path.write_bytes(data);pairing.private_permissions(path)
                store=PairingStore(loc.pairing_dir,root=home)
                before=path.read_bytes()
                with mock.patch.object(pairing,'write_private') as write:
                    with self.assertLogs(pairing.__name__,level='WARNING') as logs:
                        with self.assertRaisesRegex(ValueError,'pairing.json'):
                            store.create_code('default')
                    self.assertTrue(any('Sidecar for Chrome refused unreadable or invalid pairing.json; state unchanged.' in line for line in logs.output))
                    write.assert_not_called()
                with self.assertLogs(pairing.__name__, level='WARNING') as logs:
                    report=location.doctor_report(loc)
                self.assertTrue(any(pairing.PAIRING_STATE_REFUSED in line for line in logs.output))
                self.assertFalse(report['ok'])
                self.assertTrue(any(c['check']=='pairing file contents' and not c['ok'] and c['path']==str(path) for c in report['checks']))
                self.assertEqual(path.read_bytes(),before)

    def test_status_command_diagnostic(self):
        # Real registration closure, with only state I/O mocked to inject unreadability.
        class Context:
            settings={}
            def get_config(self,name,default=None): return default
            def register_tool(self,**kw): pass
            def register_command(self,name,handler,**kw): self.command=handler
        ctx=Context()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(plugin,'_home',return_value=Path(tmp)), mock.patch.object(plugin,'_root',return_value=Path(tmp)):
            plugin.register(ctx)
            with mock.patch.object(pairing.PairingStore,'entries',side_effect=pairing.PairingStateUnreadable()):
                self.assertIn('pairing.json',ctx.command('status'))
                self.assertIn('doctor',ctx.command('status'))

    @unittest.skipUnless(os.name == 'nt', 'real Windows FILE_READ_DATA denial')
    def test_real_read_denial_has_fixed_doctor_and_store_message(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            home=Path(tmp)
            loc=location.state_location(home,home,'default',local_appdata_dir=home)
            pairing.secure_dir(loc.pairing_dir,loc.anchor)
            pairing.write_private(loc.pairing_file,'{}',loc.anchor)
            security=pairing._windows_security()
            sid=security.sid
            saved_sddl=security.read(loc.pairing_file)
            before=loc.pairing_file.read_bytes()
            result=subprocess.run(['icacls',str(loc.pairing_file),'/deny','*'+sid+':(RD)'],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            try:
                with self.assertRaises(PermissionError): loc.pairing_file.read_bytes()
                with self.assertLogs(pairing.__name__,level='WARNING') as logs:
                    report=location.doctor_report(loc)
                self.assertIn(pairing.PAIRING_STATE_REFUSED,'\n'.join(logs.output))
                self.assertIn('pairing.json is unreadable or invalid',location.doctor_text(report))
                self.assertFalse(report['ok'])
                with self.assertRaises(pairing.PairingStateUnreadable):
                    PairingStore(loc.pairing_dir,root=loc.anchor).entries()
            finally:
                result=subprocess.run(['icacls',str(loc.pairing_file),'/remove:d','*'+sid],capture_output=True)
                self.assertEqual(result.returncode,0,result.stderr)
                # icacls /deny also strips rights from the existing explicit allow.
                # Restore the exact descriptor, not merely the deny ACE.
                security.apply(loc.pairing_file,saved_sddl)
            self.assertEqual(loc.pairing_file.read_bytes(),before)
