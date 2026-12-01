# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R35 safe diagnostic metadata survives the broker's fixed-text error mapper."""
import json
import unittest
from . import test_integration as integration
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import cron_support
from sidecar_chrome_test_plugin.catalog import BY_NAME


class MailDiagnostics(unittest.TestCase):
    def test_stage_and_visibility_survive_with_partial_draft_semantics(self):
        for stage in ('new_button', 'reply_button', 'compose_wait', 'draft_id', 'fields', 'rows', 'open',
                      'attach_target', 'attach_button', 'attach_menu', 'file_input', 'upload', 'chip', 'save', 'readback', 'open_tab'):
            error = cron_support.annotate(broker_module._extension_failure({
                'code': 'mail_op_failed', 'stage': stage, 'pageVisible': True,
                'draftLeftBehind': True, 'message': 'Private fixture content'}))['error']
            self.assertEqual((error['stage'], error['pageVisible'], error['draftLeftBehind'], error['retryable']),
                             (stage, True, True, False))
            self.assertNotIn('Private fixture content', json.dumps(error))

    def test_untrusted_metadata_is_not_reflected(self):
        for stage in ('Private fixture subject', ['compose_wait'], None):
            error = broker_module._extension_failure({'code': 'mail_op_failed', 'stage': stage, 'pageVisible': 'yes'})['error']
            self.assertEqual((error['stage'], error['pageVisible']), ('unknown', False))
        error = broker_module._extension_failure({'code': 'denied', 'stage': 'compose_wait', 'pageVisible': True})['error']
        self.assertNotIn('stage', error)
        self.assertNotIn('pageVisible', error)

    def test_tool_descriptions_explain_diagnostics(self):
        for name in ('chrome_mail_draft_new', 'chrome_mail_draft_reply', 'chrome_mail_draft_attach', 'chrome_mail_open'):
            text = BY_NAME[name]['description']
            self.assertIn('compose_wait', text)
            self.assertIn('pageVisible', text)
