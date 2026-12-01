# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import package_extension
from release_manifest import (ABBREVIATED_HASH, DEFAULT_RECEIPTS, PLUGIN_DIR, ROOT, build_manifest,
                              load_receipts, main, match_hash, release_gaps, tree_digest)

SMALL_RUNTIME = ("manifest.json", "background.js", "sidepanel/sidepanel.html")
HAVE_GIT = shutil.which("git") is not None
GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
           "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
           "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"}


def small_packager_source():
    """The real packager with a three-file runtime allowlist (for a tiny test extension)."""
    source = (ROOT / "scripts" / "package_extension.py").read_text(encoding="utf-8")
    replaced, count = re.subn(r"(?ms)^RUNTIME_FILES = \(.*?^\)", "RUNTIME_FILES = " + repr(SMALL_RUNTIME), source)
    assert count == 1
    return replaced


@unittest.skipUnless(HAVE_GIT, "needs git")
class ReleaseManifestTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.put(f"{PLUGIN_DIR}/plugin.yaml", "name: atlas-sidecar-chrome\nversion: 0.1.0\n")
        self.put(f"{PLUGIN_DIR}/__init__.py", "# plugin\n")
        self.put(f"{PLUGIN_DIR}/tests/test_x.py", "# test\n")
        self.put("extension/manifest.json", json.dumps({"manifest_version": 3, "version": "0.1.0"}))
        self.put("extension/background.js", "// runtime\n")
        self.put("extension/sidepanel/sidepanel.html", "<h1>Sidecar</h1>\n")
        self.put("LICENSE", "LICENSE\n")
        self.put("NOTICE", "NOTICE\n")
        self.put("scripts/package_extension.py", small_packager_source())
        self.put("catalog/atlas-sidecar-chrome.yaml", "name: atlas-sidecar-chrome\nsha: TODO\n")
        self.commit("initial")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True,
                              env={**os.environ, **GIT_ENV}).stdout.decode().strip()

    def put(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def independent_zip_sha(self):
        """The real packager run on the working copy (equal to the commit here)."""
        out = Path(self.temp.name) / "independent"
        shutil.rmtree(out, ignore_errors=True)
        _, digest = package_extension.package(self.repo / "extension", out, self.repo, runtime=SMALL_RUNTIME)
        return digest

    def test_binds_commit_plugin_files_and_extension_zip(self):
        manifest = build_manifest(self.repo, "HEAD", [])
        self.assertEqual(manifest["commit"], self.git("rev-parse", "HEAD"))
        tracked = sorted(self.git("ls-files", PLUGIN_DIR).splitlines())
        self.assertEqual([f["path"] for f in manifest["plugin"]["files"]], tracked)
        for entry in manifest["plugin"]["files"]:
            data = (self.repo / entry["path"]).read_bytes()
            self.assertEqual(entry["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(entry["bytes"], len(data))
        lines = "".join(f"{hashlib.sha256((self.repo / p).read_bytes()).hexdigest()}  {p}\n" for p in tracked)
        self.assertEqual(manifest["plugin"]["treeSha256"], hashlib.sha256(lines.encode()).hexdigest())
        self.assertEqual(manifest["extension"]["zipSha256"], self.independent_zip_sha())
        self.assertEqual(manifest["extension"]["members"], len(SMALL_RUNTIME) + 2)
        self.assertEqual(manifest["version"], {"extension": "0.1.0", "plugin": "0.1.0"})
        self.assertEqual(manifest["catalog"]["sha"], "TODO")
        self.assertFalse(manifest["catalog"]["pinnedToThisCommit"])
        # Deterministic: the same commit gives byte-identical JSON.
        self.assertEqual(json.dumps(manifest), json.dumps(build_manifest(self.repo, "HEAD", [])))

    def test_describes_the_commit_not_the_working_tree(self):
        before = build_manifest(self.repo, "HEAD", [])
        self.put(f"{PLUGIN_DIR}/__init__.py", "# changed, not committed\n")
        self.put("extension/background.js", "// changed, not committed\n")
        self.put(f"{PLUGIN_DIR}/untracked.py", "# never committed\n")
        self.assertEqual(json.dumps(before), json.dumps(build_manifest(self.repo, "HEAD", [])))
        (self.repo / PLUGIN_DIR / "untracked.py").unlink()
        after_commit = self.commit("change")
        after = build_manifest(self.repo, "HEAD", [])
        self.assertEqual(after["commit"], after_commit)
        self.assertNotEqual(after["plugin"]["treeSha256"], before["plugin"]["treeSha256"])
        self.assertNotEqual(after["extension"]["zipSha256"], before["extension"]["zipSha256"])
        # An earlier commit is still described exactly as before.
        self.assertEqual(json.dumps(before), json.dumps(build_manifest(self.repo, before["commit"], [])))

    def test_a_packager_refusal_fails_the_manifest(self):
        self.put("extension/unlisted.js", "// not in the allowlist\n")
        self.commit("unlisted file")
        with self.assertRaisesRegex(ValueError, "Unlisted"):
            build_manifest(self.repo, "HEAD", [])

    def test_receipts_that_tested_these_exact_hashes(self):
        manifest = build_manifest(self.repo, "HEAD", [])
        commit, zip_sha, tree_sha = manifest["commit"], manifest["extension"]["zipSha256"], manifest["plugin"]["treeSha256"]
        init_sha = manifest["plugin"]["files"][0]["sha256"]
        init_path = manifest["plugin"]["files"][0]["path"]
        other = "0" * 64
        receipts = [
            {"id": "exact-both", "tested": {"extensionZipSha256": zip_sha, "pluginTreeSha256": tree_sha}},
            {"id": "same-commit", "tested": {"commit": commit, "extensionZipSha256": zip_sha}},
            {"id": "abbrev-zip", "tested": {"extensionZipSha256": zip_sha[:8] + "\u2026" + zip_sha[-5:],
                                            "pluginFileSha256Prefixes": {init_path: init_sha[:16]}}},
            {"id": "other-build", "tested": {"extensionZipSha256": other, "pluginTreeSha256": other,
                                             "pluginFileSha256Prefixes": {init_path: "deadbeefdeadbeef"}}},
            {"id": "nothing-recorded", "tested": {}},
        ]
        manifest = build_manifest(self.repo, "HEAD", receipts)
        self.assertEqual(manifest["testedBy"], {
            "extensionZipExact": ["exact-both", "same-commit"],
            "extensionZipAbbreviated": ["abbrev-zip"],
            "pluginTree": ["exact-both", "same-commit"],
            "pluginFilesPartial": ["abbrev-zip"],
        })
        by_id = {r["id"]: r for r in manifest["receipts"]}
        self.assertEqual(by_id["other-build"]["extensionZip"], "differs")
        self.assertEqual(by_id["other-build"]["plugin"], "differs")
        self.assertEqual(by_id["abbrev-zip"]["plugin"], "partial: 1 of 1 recorded file hash prefixes match")
        self.assertEqual(by_id["nothing-recorded"]["extensionZip"], "not recorded")
        self.assertEqual(release_gaps(manifest), [])
        unbound = build_manifest(self.repo, "HEAD", receipts[2:])
        self.assertEqual(len(release_gaps(unbound)), 2)

    def test_cli_writes_manifest_and_require_receipts_gates(self):
        receipts_file = Path(self.temp.name) / "receipts.json"
        receipts_file.write_text(json.dumps({"schema": 1, "receipts": []}), encoding="utf-8")
        out = Path(self.temp.name) / "release" / "MANIFEST.json"
        args = ["--repo", str(self.repo), "--receipts", str(receipts_file), "--out", str(out)]
        self.assertEqual(main(args), 0)
        written = out.read_bytes()
        self.assertTrue(written.endswith(b"}\n") and b"\r\n" not in written)
        self.assertEqual(json.loads(written)["commit"], self.git("rev-parse", "HEAD"))
        self.assertEqual(main(args + ["--require-receipts"]), 1)
        manifest = json.loads(written)
        receipts_file.write_text(json.dumps({"schema": 1, "receipts": [{"id": "macos-0.1.1-broker-host", "tested": {
            "commit": manifest["commit"], "extensionZipSha256": manifest["extension"]["zipSha256"]}}]}),
            encoding="utf-8")
        self.assertEqual(main(args + ["--require-receipts"]), 0)

    def test_bad_receipts_are_refused(self):
        path = Path(self.temp.name) / "bad.json"
        for bad in ([{"id": "x", "tested": {}}],                                    # id too short
                    [{"id": "dup-id", "tested": {}}, {"id": "dup-id", "tested": {}}],
                    [{"id": "bad-hash", "tested": {"extensionZipSha256": "abc"}}],
                    [{"id": "bad-commit", "tested": {"commit": "fa58a09"}}],
                    [{"id": "bad-receipt-hash", "tested": {"receiptSha256": "8cafb97a\u2026c1601"}}],
                    [{"id": "bad-prefix", "tested": {"pluginFileSha256Prefixes": {"elsewhere/x.py": "407247e1"}}}]):
            path.write_text(json.dumps({"receipts": bad}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_receipts(path)


class MatchHashTest(unittest.TestCase):
    def test_match_kinds(self):
        actual = hashlib.sha256(b"x").hexdigest()
        self.assertEqual(match_hash(actual, actual), "exact")
        self.assertEqual(match_hash(actual[:8] + "\u2026" + actual[-5:], actual), "abbreviated")
        self.assertEqual(match_hash(actual[:8] + "\u2026" + "00000", actual), "differs")
        self.assertEqual(match_hash(None, actual), "not recorded")
        self.assertIsNone(ABBREVIATED_HASH.fullmatch(actual))
        self.assertEqual(tree_digest([{"path": "b", "sha256": "2"}, {"path": "a", "sha256": "1"}]),
                         hashlib.sha256(b"1  a\n2  b\n").hexdigest())


class ShippedReceiptsTest(unittest.TestCase):
    def test_registry_is_valid_and_has_no_local_identifiers(self):
        receipts = load_receipts(DEFAULT_RECEIPTS)
        self.assertGreaterEqual(len(receipts), 3)
        text = DEFAULT_RECEIPTS.read_text(encoding="utf-8")
        # Built from pieces so this test file does not itself contain the words it forbids.
        for word in ("/Us" + "ers/", "jona" + "than", "Jri" + "ve", "AT" + "LAS", ".hermes/" + "profiles", ":\\"):
            self.assertNotIn(word, text)

    @unittest.skipUnless(HAVE_GIT and (ROOT / ".git").exists(), "needs a git checkout")
    def test_recorded_commits_reproduce_the_hashes_their_receipts_recorded(self):
        """The receipts' own hashes, rebuilt from the commits they name (skipped in a shallow clone)."""
        receipts = {r["id"]: r for r in load_receipts(DEFAULT_RECEIPTS)}
        cases = (("fa58a09af2956cb912509dcf2b12904764e32356", ("windows-r2-suites",)),
                 ("ed7b2e3cc645e2d15b26d61e187d97b568a8fc59", ("windows-i3-gui",)),
                 ("3cea18b3adc4304df5f39346c5e191258220fde3", ("macos-r3-live", "windows-r3-gui")))
        ran = 0
        for commit, rids in cases:
            if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", commit + "^{commit}"],
                              capture_output=True).returncode != 0:
                continue
            ran += 1
            manifest = build_manifest(ROOT, commit, list(receipts.values()))
            for rid in rids:
                self.assertEqual(manifest["extension"]["zipSha256"], receipts[rid]["tested"]["extensionZipSha256"])
                self.assertIn(rid, manifest["testedBy"]["extensionZipExact"])
                if "pluginTreeSha256" in receipts[rid]["tested"]:
                    self.assertEqual(manifest["plugin"]["treeSha256"], receipts[rid]["tested"]["pluginTreeSha256"])
                    self.assertIn(rid, manifest["testedBy"]["pluginTree"])
        if not ran:
            self.skipTest("receipt commits are not in this clone")


if __name__ == "__main__":
    unittest.main()
