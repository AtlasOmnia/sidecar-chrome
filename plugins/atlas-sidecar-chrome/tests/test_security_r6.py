# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Small R6 protocol/store reliability regressions."""
import unittest
from unittest import mock
from .helpers import PairingStore
from sidecar_chrome_test_plugin import proto3, pairing

class R6Validation(unittest.TestCase):
    def test_nonce_and_id_trailing_newline(self):
        self.assertFalse(proto3.valid_nonce(proto3.new_nonce() + '\n'))
        self.assertFalse(proto3.valid_pairing_id(proto3.new_pairing_id() + '\n'))

    def test_surrogates_rejected_before_hashing(self):
        for value in ['\ud800', 'a\udfff', '\ud800\udfff']:
            self.assertFalse(pairing.valid_label(value))
            self.assertFalse(pairing.valid_chrome_profile(value))
        self.assertTrue(pairing.valid_label('Café'))

    def test_oversize_read_is_not_empty_and_never_written(self):
        store = object.__new__(PairingStore)
        store.root = None
        with mock.patch.object(pairing, 'read_private', side_effect=ValueError('state file too large')), mock.patch.object(pairing, 'write_private') as write:
            with self.assertRaises(ValueError):
                store._load('pairing.json')
            write.assert_not_called()
