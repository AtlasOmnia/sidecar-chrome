# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R33 (plugin 0.4.2): live findings of 0.4.1 on the real Outlook app with a small local model in a cron job. The model
called a generic tab tool by a name the mail toolset did not offer, never closed its tab and could not tell an unrendered
list from an empty mailbox. The mail tools now open, reuse and close their own tab (chrome_mail_open_tab /
chrome_mail_close_tab, extension feature mail-tab-v1), the mail toolset offers no generic tab tools, descriptions say
exactly what to pass, and mail_list_not_ready is a retryable code with fixed text."""
import json
import unittest

from . import test_integration as integration   # module imports: their test classes are not collected twice
from . import test_plugin as plugin_tests
from .helpers import plugin
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import cron_support
from sidecar_chrome_test_plugin.catalog import BY_NAME, TOOLS, validate

SESSION = 's-' + 'f' * 32


class MailTabSchemas(unittest.TestCase):
    def test_open_and_close_tab_are_offered_with_exact_instructions(self):
        opener, closer = BY_NAME['chrome_mail_open_tab'], BY_NAME['chrome_mail_close_tab']
        self.assertEqual((opener['canonical'], closer['canonical']), ('chrome.mail.openTab', 'chrome.mail.closeTab'))
        for text in ('Step 1 of every mail job', 'Pass no arguments: {}', 'do not pass tabId', 'chrome_mail_close_tab {}',
                     'chrome_mail_ready {}', '0.4.2 or later'):
            self.assertIn(text, opener['description'])
        for text in ('Last step of a mail job', 'Pass no arguments: {}', "never closes the person's own tabs"):
            self.assertIn(text, closer['description'])
        validate('chrome.mail.openTab', {})
        validate('chrome.mail.openTab', {'site': 'outlook.cloud.microsoft'})
        validate('chrome.mail.closeTab', {})
        for canonical, args in (('chrome.mail.openTab', {'url': 'https://evil.example/'}), ('chrome.mail.openTab', {'site': 5}),
                                ('chrome.mail.closeTab', {'tabId': 'x'}), ('chrome.mail.closeTab', {'tabIds': [1]})):
            with self.subTest(canonical=canonical, args=args), self.assertRaises(ValueError):
                validate(canonical, args)

    def test_mail_tools_say_tab_id_is_optional_and_what_to_pass(self):
        for tool in TOOLS:
            if tool['canonical'].startswith('chrome.mail.') and 'tabId' in tool['parameters']['properties'] and tool['canonical'] != 'chrome.mail.closeTab':
                with self.subTest(tool=tool['name']):
                    self.assertIn('Leave it out', tool['parameters']['properties']['tabId']['description'])
        self.assertIn('Step 2 of a mail job', BY_NAME['chrome_mail_ready']['description'])
        self.assertIn('Pass no arguments: {}', BY_NAME['chrome_mail_ready']['description'])
        self.assertIn('{"limit": 5}', BY_NAME['chrome_mail_list']['description'])
        self.assertIn('mail_list_not_ready', BY_NAME['chrome_mail_list']['description'])
        self.assertIn('{"id": "<id>"}', BY_NAME['chrome_mail_open']['description'])


class MailListNotReady(unittest.TestCase):
    def test_new_codes_pass_through_with_fixed_text_and_retry_semantics(self):
        value = broker_module._extension_failure({'code': 'mail_list_not_ready', 'message': 'Quarterly safety walk page text'})
        self.assertEqual(value['error']['code'], 'mail_list_not_ready')
        self.assertIn('not an empty mailbox', value['error']['message'])
        self.assertNotIn('Quarterly', json.dumps(value))
        annotated = cron_support.annotate(value)
        self.assertEqual((annotated['error']['retryable'], annotated['error']['retryAfterMs']), (True, 5000))
        self.assertIn('never report "no mail"', annotated['error']['remediation'])
        granted = cron_support.annotate(broker_module._extension_failure({'code': 'mail_site_not_granted'}))
        self.assertEqual(granted['error']['code'], 'mail_site_not_granted')
        self.assertFalse(granted['error']['retryable'])
        self.assertIn('granted sites', granted['error']['message'])
        self.assertIn('chrome_mail_open_tab {}', cron_support.REMEDIATION['adapter_not_available'])
        self.assertIn('chrome_mail_open_tab {}', broker_module.ERROR_MESSAGES['adapter_not_available'])


class MailToolsetHasNoTabTools(unittest.TestCase):
    setUp, gateway = plugin_tests.PluginTests.setUp, plugin_tests.PluginTests.gateway

    def test_mail_toolset_offers_the_tab_tools_and_no_generic_tab_or_navigation_tool(self):
        self.gateway(False)
        ctx = plugin_tests.FakeCtx({'broker_port': self.port, 'toolset': 'mail'})
        plugin.register(ctx)
        self.addCleanup(ctx.unload)
        for name in ('chrome_mail_open_tab', 'chrome_mail_close_tab', 'chrome_mail_ready', 'chrome_mail_list', 'chrome_mail_open'):
            self.assertIn(name, ctx.tools)
        for name in ('chrome_tabs_list', 'chrome_tabs_create', 'chrome_tabs_close', 'chrome_navigate', 'chrome_click'):
            self.assertNotIn(name, ctx.tools)


class MailTabThroughTheBroker(integration.BrokerBase):
    def _connect(self, features):
        token = self.pair()
        seen = []
        answer = lambda m: (seen.append(m['tool']) or {'ok': True, 'data': {'tabId': 7, 'reused': False, 'site': 'https://outlook.cloud.microsoft'}})
        client, _responder = self.connect(token, answer=answer)
        client.send({'type': 'links', 'profiles': ['test'], 'features': features})
        self.wait_for(lambda: set(features) <= self.broker._sessions['Chrome'].features)
        return seen

    def test_an_extension_without_mail_tab_v1_gets_mail_not_supported(self):
        seen = self._connect(['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1'])
        for tool in ('chrome.mail.openTab', 'chrome.mail.closeTab'):
            value = self.broker.command(tool, {}, profile='test', caller='cron', session=SESSION)
            self.assertEqual(value['error']['code'], 'mail_not_supported', tool)
            self.assertIn('0.4.2 or later', value['error']['message'])
        self.assertEqual(seen, [], 'nothing reached Chrome')

    def test_a_mail_tab_v1_extension_receives_the_command(self):
        seen = self._connect(['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1'])
        value = self.broker.command('chrome.mail.openTab', {}, profile='test', caller='cron', session=SESSION)
        self.assertEqual((value['ok'], value['data']['tabId']), (True, 7))
        self.assertEqual(seen, ['chrome.mail.openTab'])

    def test_version(self):
        self.assertEqual(broker_module.VERSION, '0.4.6.2')


if __name__ == '__main__':
    unittest.main()
