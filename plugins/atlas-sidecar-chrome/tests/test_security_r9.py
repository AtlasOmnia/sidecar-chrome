# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R9 fixed, structured partial-effect diagnostics (never echo page text)."""
import unittest
from .helpers import plugin
from sidecar_chrome_test_plugin import broker


class R9Diagnostics(unittest.TestCase):
    def test_target_changed_never_promises_no_effects(self):
        self.assertNotIn('nothing was done', broker.failure('target_changed')['error']['message'])

    def test_partial_closes_are_named(self):
        result = broker._extension_failure({'code': 'target_changed', 'message': 'page secret', 'closedTabIds': [12, 19]})
        self.assertEqual(result['error']['closedTabIds'], [12, 19])
        self.assertIn('12, 19', result['error']['message'])
        self.assertNotIn('page secret', result['error']['message'])
        self.assertNotIn('nothing was done', result['error']['message'])

    def test_r12_not_dispatched_names_prior_closes_without_no_effect_claim(self):
        result = broker._extension_failure({'code': 'not_dispatched', 'message': 'page secret', 'closedTabIds': [12, 19]})
        self.assertEqual(result['error']['closedTabIds'], [12, 19])
        self.assertIn('12, 19', result['error']['message'])
        self.assertNotIn('nothing was closed', result['error']['message'])
        self.assertNotIn('page secret', result['error']['message'])

    def test_invalid_partial_ids_are_not_echoed(self):
        for value in [['secret'], [True], [-1], [1.5], list(range(51))]:
            with self.subTest(value=value):
                result = broker._extension_failure({'code': 'target_changed', 'closedTabIds': value})
                self.assertNotIn('closedTabIds', result['error'])

    def test_settling_and_ceiling_are_fixed_codes(self):
        for code in ['window_settling', 'workspace_full', 'cap_reached_user_used_tabs', 'agent_tabs_full']:
            with self.subTest(code=code):
                result = broker._extension_failure({'code': code, 'message': 'page secret'})
                self.assertEqual(result['error']['code'], code)
                self.assertNotIn('page secret', result['error']['message'])
