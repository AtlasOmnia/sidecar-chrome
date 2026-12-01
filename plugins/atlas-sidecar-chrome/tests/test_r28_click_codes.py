# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R28 (plugin 0.2.2): honest click refusals.

Extension 0.2.3 reports a hidden, invisible, disabled or non-clickable click target as
``target_not_usable`` and a click target that matches nothing (or a stale nodeId) as
``target_not_found``. Before, both arrived as ``invalid_args`` ("check the tool schema"), so agents
kept retrying correct arguments. The broker relays the new code with fixed text (never page text), and
the tool descriptions tell agents to open a link unattended by reading its href and navigating.
"""
import unittest

from .test_integration import BrokerBase
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin.catalog import TOOLS


class ClickRefusalCodes(BrokerBase):
    def test_target_not_usable_and_not_found_keep_fixed_messages(self):
        token = self.pair()
        codes = iter(('target_not_usable', 'target_not_found'))
        self.connect(token, answer=lambda m: {'ok': False, 'error': {'code': next(codes), 'message': 'page secret text'}})
        for expected in ('target_not_usable', 'target_not_found'):
            with self.subTest(code=expected):
                result = self.broker.command('chrome.click', {'selector': 'a'}, profile='test')
                self.assertEqual(result['error']['code'], expected)
                self.assertEqual(result['error']['message'], broker_module.ERROR_MESSAGES[expected])
                self.assertNotIn('page secret text', result['error']['message'])
                self.assertNotIn('schema', result['error']['message'])


class ClickRefusalText(unittest.TestCase):
    def test_messages_name_the_cause_and_the_way_out(self):
        usable = broker_module.ERROR_MESSAGES['target_not_usable']
        for phrase in ('hidden', 'nothing was clicked', 'chrome_find_element', 'href', 'chrome_navigate'):
            self.assertIn(phrase, usable)
        found = broker_module.ERROR_MESSAGES['target_not_found']
        # Clicks use the code too now, so the text no longer claims only typing.
        self.assertIn('nothing was clicked or typed', found)
        self.assertIn('target_not_usable', broker_module.EXTENSION_CODES)

    def test_descriptions_explain_href_and_the_click_codes(self):
        by = {tool['name']: tool['description'] for tool in TOOLS}
        self.assertIn('href', by['chrome_find_element'])
        self.assertIn('chrome_navigate', by['chrome_find_element'])
        for name in ('chrome_click', 'chrome_click_by_text'):
            self.assertIn('target_not_usable', by[name])
            self.assertIn('target_not_found', by[name])


if __name__ == '__main__':
    unittest.main()
