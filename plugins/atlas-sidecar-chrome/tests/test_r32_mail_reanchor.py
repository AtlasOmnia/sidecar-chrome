# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R32 (plugin 0.4.1): Outlook creates a draft as soon as compose opens, so a failed mail draft operation reports the
draft it left behind. The broker passes ``draftLeftBehind`` and a validated ``draftId`` through with fixed text, cron
annotation never marks that failure retryable, and the tool descriptions tell the model not to start another draft."""
import json
import unittest

from . import test_integration as integration   # module import: its test classes are not collected twice
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import cron_support
from sidecar_chrome_test_plugin.catalog import BY_NAME

DRAFT_ID = 'd-0123456789abcdef01234567'


class DraftLeftBehindText(unittest.TestCase):
    def test_extension_failure_keeps_a_validated_draft_id_with_fixed_text(self):
        value = broker_module._extension_failure({'code': 'mail_op_failed', 'draftLeftBehind': True, 'draftId': DRAFT_ID,
                                                  'message': 'Quarterly safety walk page text'})
        error = value['error']
        self.assertEqual((error['code'], error['draftLeftBehind'], error['draftId']), ('mail_op_failed', True, DRAFT_ID))
        self.assertIn('A draft was left in Drafts (draftId ' + DRAFT_ID + ')', error['message'])
        self.assertIn('not sent or discarded', error['message'])
        self.assertNotIn('repeat', error['message'], 'the usual mail_op_failed text invites a retry; this one must not')
        self.assertNotIn('Quarterly', json.dumps(value))

    def test_unknown_draft_id_shapes_and_non_mail_codes_carry_nothing(self):
        bad = broker_module._extension_failure({'code': 'mail_op_failed', 'draftLeftBehind': True, 'draftId': 'Quarterly safety walk'})
        self.assertEqual(bad['error']['draftLeftBehind'], True)
        self.assertNotIn('draftId', bad['error'])
        self.assertIn('may have been left in Drafts', bad['error']['message'])
        self.assertNotIn('Quarterly', json.dumps(bad))
        for error in ({'code': 'mail_op_failed', 'draftLeftBehind': 'yes', 'draftId': DRAFT_ID},
                      {'code': 'denied', 'draftLeftBehind': True, 'draftId': DRAFT_ID}):
            with self.subTest(error=error):
                value = broker_module._extension_failure(error)
                self.assertNotIn('draftLeftBehind', value['error'])
                self.assertNotIn('draftId', value['error'])

    def test_cron_annotation_never_retries_a_draft_left_behind(self):
        value = cron_support.annotate(broker_module._extension_failure({'code': 'mail_op_failed', 'draftLeftBehind': True, 'draftId': DRAFT_ID}))
        self.assertFalse(value['error']['retryable'])
        self.assertNotIn('retryAfterMs', value['error'])
        self.assertIn('Do not repeat the step', value['error']['remediation'])
        plain = cron_support.annotate(broker_module._extension_failure({'code': 'mail_op_failed'}))
        self.assertEqual(plain['error']['remediation'], cron_support.REMEDIATION['mail_op_failed'])

    def test_descriptions_explain_draft_creation_and_autosave(self):
        new = BY_NAME['chrome_mail_draft_new']['description']
        for text in ('creates the draft as soon as compose opens', 'draftLeftBehind: true', 'never discards it'):
            self.assertIn(text, new)
        self.assertIn('draftLeftBehind', BY_NAME['chrome_mail_draft_reply']['description'])
        self.assertIn('autosave: true', BY_NAME['chrome_mail_draft_save']['description'])
        self.assertIn('opens and closes the account menu once', BY_NAME['chrome_mail_ready']['description'])


class DraftLeftBehindThroughTheBroker(integration.BrokerBase):
    def test_a_draft_left_behind_reaches_the_tool_result(self):
        token = self.pair()
        answer = {'ok': False, 'error': {'code': 'mail_op_failed', 'draftLeftBehind': True, 'draftId': DRAFT_ID, 'message': 'page text'}}
        client, _responder = self.connect(token, answer=lambda m: answer if m['tool'] == 'chrome.mail.draftNew' else {'ok': True, 'data': {}})
        client.send({'type': 'links', 'profiles': ['test'], 'features': ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1']})
        self.wait_for(lambda: 'mail-v1' in self.broker._sessions['Chrome'].features)
        value = self.broker.command('chrome.mail.draftNew', {'subject': 'S', 'body': 'B'}, profile='test', caller='cron', session='s-' + 'e' * 32)
        self.assertEqual((value['error']['code'], value['error']['draftLeftBehind'], value['error']['draftId']), ('mail_op_failed', True, DRAFT_ID))
        self.assertNotIn('page text', json.dumps(value))


if __name__ == '__main__':
    unittest.main()
