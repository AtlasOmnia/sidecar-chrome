# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R31 Phase 0: run the structure-capture leak tests (scripts/test_capture_structure.mjs) with the suite."""
from pathlib import Path
import shutil
import subprocess
import unittest

NODE = shutil.which('node')
HERE = Path(__file__).resolve().parent


@unittest.skipUnless(NODE, 'needs Node 22+')
class CaptureStructure(unittest.TestCase):
    def test_structure_capture_keeps_anchors_and_leaks_nothing(self):
        result = subprocess.run([NODE, '--test', str(HERE / 'test_capture_structure.mjs')], capture_output=True, text=True,
                                encoding='utf-8', timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout[-4000:] + result.stderr[-2000:])


if __name__ == '__main__':
    unittest.main()
