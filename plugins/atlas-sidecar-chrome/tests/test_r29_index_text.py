# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R29 (plugin 0.2.3): selector index, delivered clicks, visible-text lookup, snapshot links.

Extension 0.2.4 honours ``index`` for selectors, reports a click that navigated its tab in place as
done (``navigated``) instead of ``target_changed``, answers ``action_delivered`` for any refusal raised
after a click reached the page (deadline, Pause, cancellation, quarantine), finds post text through a
visible-text fallback in ``chrome_find_element``, and lists visible links in ``chrome_dom_snapshot``.
The broker relays ``action_delivered`` with fixed text, which now names every one of those causes, and
the tool descriptions say what the agent can rely on.
"""
import unittest

from .test_integration import BrokerBase
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin.catalog import TOOLS


class DeliveredClickText(BrokerBase):
    def test_action_delivered_keeps_fixed_text_naming_every_cause(self):
        token = self.pair()
        self.connect(token, answer=lambda m: {'ok': False, 'error': {'code': 'action_delivered', 'message': 'page secret text'}})
        result = self.broker.command('chrome.click', {'selector': 'a'}, profile='test')
        self.assertEqual(result['error']['code'], 'action_delivered')
        text = result['error']['message']
        self.assertEqual(text, broker_module.ERROR_MESSAGES['action_delivered'])
        self.assertNotIn('page secret text', text)
        for phrase in ('paused', 'cancelled', 'ran out of time', 'quarantined', 'Do not retry'):
            self.assertIn(phrase, text)


class R29Descriptions(unittest.TestCase):
    def setUp(self):
        self.by = {tool['name']: tool['description'] for tool in TOOLS}

    def test_find_element_documents_index_and_text_semantics(self):
        find = self.by['chrome_find_element']
        for phrase in ('index', 'Nth usable match', 'selector', 'target_not_found', 'substring', 'exact:true', 'smallest visible element'):
            self.assertIn(phrase, find)

    def test_click_tools_document_navigation_and_delivered(self):
        for name in ('chrome_click', 'chrome_click_by_text'):
            description = self.by[name]
            self.assertIn('navigated', description)
            self.assertIn('target_changed', description)
            self.assertIn('action_delivered', description)
        self.assertIn('index', self.by['chrome_click_by_text'])

    def test_dom_snapshot_documents_links(self):
        snapshot = self.by['chrome_dom_snapshot']
        self.assertIn('links', snapshot)
        self.assertIn('href', snapshot)


if __name__ == '__main__':
    unittest.main()
