# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
import base64
import json
from . import test_scripts_uploads as existing
from sidecar_chrome_test_plugin.catalog import BY_CANONICAL, validate

PDF = b'%PDF-1.7\nfixture\n%%EOF\n'
TOOL = 'chrome.mail.draftAttach'


class DraftAttach(existing.ScriptBroker):
    def setUp(self):
        super().setUp()
        self.pdf = self.allowed / 'source.pdf'
        self.pdf.write_bytes(PDF)

    def call_attach(self, **args):
        return self.broker.command(TOOL, {'draftId': 'd-fixture', 'filePath': str(self.pdf), **args},
                                   profile='test', caller='cron', session='cron-attach')

    def test_attach_approved_pdf_rename_does_not_change_source(self):
        _, responder = self.connected(features=('mail-v1', 'mail-attach-v1'))
        result = self.call_attach(fileName='outgoing.pdf')
        self.assertTrue(result['ok'], result)
        frame = responder.commands[-1]
        self.assertEqual(frame['tool'], TOOL)
        self.assertEqual(frame['args']['fileName'], 'outgoing.pdf')
        self.assertEqual(frame['upload']['name'], 'outgoing.pdf')
        self.assertEqual(frame['upload']['type'], 'application/pdf')
        self.assertEqual(base64.b64decode(frame['args']['fileBase64']), PDF)
        self.assertNotIn('filePath', frame['args'])
        self.assertNotIn(str(self.allowed), json.dumps(frame))
        self.assertEqual(self.pdf.read_bytes(), PDF)
        self.assertFalse((self.allowed / 'outgoing.pdf').exists())

    def test_attach_outside_folder_refused(self):
        _, responder = self.connected(features=('mail-v1', 'mail-attach-v1'))
        result = self.call_attach(filePath=str(self.allowed.parent / 'secret.pdf'))
        self.assertEqual((result['error']['code'], result['error']['reason']), ('file_not_allowed', 'outside_upload_dirs'))
        self.assertEqual(responder.commands, [])

    def test_attach_pdf_only_and_safe_outgoing_name(self):
        _, responder = self.connected(features=('mail-v1', 'mail-attach-v1'))
        for path, name in [(str(self.allowed / 'photo.png'), 'photo.pdf'), (str(self.pdf), '../out.pdf'),
                           (str(self.pdf), 'out.png'), (str(self.pdf), 'out\u202epdf.pdf')]:
            self.assertFalse(self.call_attach(filePath=path, fileName=name)['ok'])
        self.assertEqual(responder.commands, [])

    def test_attach_no_bytes_urls_or_missing_path_in_model_schema(self):
        spec = BY_CANONICAL[TOOL]
        self.assertEqual(set(spec['parameters']['properties']), {'draftId', 'filePath', 'fileName', 'tabId', 'timeoutMs'})
        self.assertEqual(set(spec['parameters']['required']), {'draftId', 'filePath'})
        for args in [{'draftId': 'd'}, {'draftId': 'd', 'fileBase64': 'AA=='},
                     {'draftId': 'd', 'filePath': str(self.pdf), 'url': 'https://example.invalid/a.pdf'}]:
            with self.assertRaises(ValueError):
                validate(TOOL, args)

    def test_attach_old_extension_refused_before_file_read(self):
        _, responder = self.connected(features=('mail-v1',))
        self.assertEqual(self.call_attach()['error']['code'], 'mail_not_supported')
        self.assertEqual(responder.commands, [])
