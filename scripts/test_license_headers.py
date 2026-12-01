# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""License parity with the other Sidecar plugins: SPDX headers, canonical Apache-2.0, plugin copies."""
from __future__ import annotations

import hashlib
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SUFFIXES = {".py", ".js", ".mjs", ".css", ".sh", ".ps1", ".yaml", ".html"}
EXCLUDED_PARTS = {".git", "dist", "__pycache__", "node_modules"}
# Vendored Omnia design CSS is pinned byte-for-byte by extension/sidepanel/SHA256SUMS.
VENDORED = {"extension/sidepanel/omnia-pane.css", "extension/sidepanel/omnia-tokens.css",
            "extension/sidepanel/taskpane.css"}
# Generated from the Public Suffix List; MPL-2.0 (see NOTICE), carries its own notice.
GENERATED_MPL = {"extension/src/public-suffix-list.mjs"}
SPDX = "SPDX-License-Identifier: Apache-2.0"
COPYRIGHT = "Copyright 2026 Atlas Omnia"
PLUGIN = ROOT / "plugins" / "atlas-sidecar-chrome"


def tracked_files() -> list[str]:
    listed = subprocess.run(["git", "ls-files", "-z", "--cached"], cwd=ROOT, check=True, capture_output=True).stdout
    return sorted({name for name in listed.decode("utf-8").split("\0") if name})


class LicenseTests(unittest.TestCase):
    def test_source_files_have_spdx_headers(self):
        try:
            files = tracked_files()
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("not a git checkout")
        missing = []
        for name in files:
            path = ROOT / name
            if not path.is_file() or path.suffix not in SOURCE_SUFFIXES or name in VENDORED | GENERATED_MPL:
                continue
            if any(part in EXCLUDED_PARTS for part in Path(name).parts):
                continue
            prefix = path.read_text(encoding="utf-8")[:512]
            if SPDX not in prefix or COPYRIGHT not in prefix:
                missing.append(name)
        self.assertEqual(missing, [])

    def test_generated_public_suffix_list_carries_mpl_notice(self):
        self.assertIn("Mozilla Public License", (ROOT / "extension/src/public-suffix-list.mjs").read_text(encoding="utf-8"))

    def test_license_is_canonical_apache_2(self):
        digest = hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest()
        self.assertEqual(digest, "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")

    def test_notice_contains_attribution(self):
        self.assertIn("Sidecar for Chrome \u2014 Copyright 2026 Atlas Omnia", (ROOT / "NOTICE").read_text(encoding="utf-8"))

    def test_plugin_directory_carries_identical_copies(self):
        for name in ("LICENSE", "NOTICE"):
            self.assertEqual((PLUGIN / name).read_bytes(), (ROOT / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main()
