# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
import unittest
import zipfile

from package_extension import (DEV_ONLY_DIRS, DEV_ONLY_FILES, FIXED_TIME, ROOT, RUNTIME_FILES,
                               classify, package)

SMALL_RUNTIME = ("manifest.json", "background.js", "sidepanel/sidepanel.html")


class PackageTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "extension"
        self.source.mkdir()
        self.legal = self.root / "legal"
        self.legal.mkdir()
        for name in ("LICENSE", "NOTICE"):
            (self.legal / name).write_text(name + "\n", encoding="utf-8", newline="\n")
        self.put("manifest.json", json.dumps({"manifest_version": 3, "version": "0.1.0"}))
        self.put("background.js", "// runtime\n")
        self.put("sidepanel/sidepanel.html", "<h1>Sidecar</h1>\n")

    def put(self, name, data):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8", newline="\n")
        return path

    def build(self, out="out", runtime=SMALL_RUNTIME):
        return package(self.source, self.root / out, self.legal, runtime=runtime)

    def test_deterministic_metadata_and_checksum(self):
        a, digest = self.build("out1")
        first = a.read_bytes()
        for path in self.source.rglob("*"):
            if path.is_file():
                os.utime(path, (1700000000, 1700000000))
                path.chmod(0o600)
        b, second_digest = self.build("out2")
        self.assertEqual(first, b.read_bytes())
        self.assertEqual(digest, second_digest)
        self.assertEqual(digest, hashlib.sha256(first).hexdigest())
        self.assertEqual(a.name, "sidecar-chrome-extension-0.1.0.zip")
        self.assertEqual((a.parent / "SHA256SUMS").read_bytes(),
                         f"{digest}  {a.name}\n".encode("ascii"))
        with zipfile.ZipFile(a) as archive:
            names = archive.namelist()
            self.assertEqual(names, sorted(names))
            self.assertEqual(set(names), set(SMALL_RUNTIME) | {"LICENSE", "NOTICE"})
            self.assertEqual(archive.read("LICENSE"), b"LICENSE\n")
            self.assertEqual(archive.read("NOTICE"), b"NOTICE\n")
            for member in archive.infolist():
                self.assertEqual(member.date_time, FIXED_TIME)
                self.assertEqual(member.create_system, 3)
                self.assertEqual(member.external_attr >> 16, 0o100644)
                self.assertEqual(member.compress_type, zipfile.ZIP_STORED)

    def test_dev_only_and_noise_are_skipped_not_shipped(self):
        skipped = ["test/check.js", "test/fixtures/a.js", "sidepanel/test/chrome-stub.js",
                   "tools/build-public-suffix-list.mjs", "tools/data/list.dat", "EXTENSION_ID.txt", "sidepanel/DESIGN.md", "sidepanel/verify-vendor.mjs",
                   ".DS_Store", "src/.DS_Store", "src/__pycache__/x.pyc", "node_modules/a.js"]
        for name in skipped:
            self.put(name, "not shipped")
        archive, _ = self.build()
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(set(z.namelist()), set(SMALL_RUNTIME) | {"LICENSE", "NOTICE"})

    def test_any_unlisted_file_fails_the_build(self):
        for name in [".secret", ".env", "src/new-module.mjs", "README.md", "src/a.test.mjs",
                     "src/code.js.map", "tests/a.txt", "sidepanel/notes.txt", "LICENSE",
                     "sidepanel/test-not-a-dir.js", "testdata/x.json"]:
            with self.subTest(name=name):
                path = self.put(name, "unlisted")
                out = self.root / ("out-" + name.replace("/", "_"))
                with self.assertRaisesRegex(ValueError, "Unlisted file"):
                    package(self.source, out, self.legal, runtime=SMALL_RUNTIME)
                self.assertFalse(out.exists(), "no archive is written for a refused tree")
                path.unlink()

    def test_missing_runtime_file_fails_the_build(self):
        with self.assertRaisesRegex(ValueError, "missing.*src/gone.js"):
            self.build(runtime=SMALL_RUNTIME + ("src/gone.js",))

    def test_symlinks_fail_the_build(self):
        if os.name == "nt":
            self.skipTest("Windows symlinks may require developer privileges")
        link = self.source / "background-link.js"
        link.symlink_to(self.source / "background.js")
        with self.assertRaisesRegex(ValueError, "Symlink"):
            self.build(runtime=SMALL_RUNTIME + ("background-link.js",))
        link.unlink()
        (self.source / "linked-dir").symlink_to(self.legal, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            self.build()

    def test_rejects_unsafe_versions(self):
        for version in ["../oops", "1/2", "1.2.3.4.5", "1.65536", "01.2", "0", 12]:
            with self.subTest(version=version):
                self.put("manifest.json", json.dumps({"version": version}))
                with self.assertRaises(ValueError):
                    self.build()

    def test_rejects_output_inside_source_and_reserved_member(self):
        with self.assertRaises(ValueError):
            package(self.source, self.source / "dist", self.legal, runtime=SMALL_RUNTIME)
        self.put("LICENSE", "duplicate")
        with self.assertRaises(ValueError):
            self.build(runtime=SMALL_RUNTIME + ("LICENSE",))

    def test_classify_is_path_exact(self):
        self.assertEqual(classify(PurePosixPath("test/x.js")), "dev")
        self.assertEqual(classify(PurePosixPath("sidepanel/test/x.mjs")), "dev")
        self.assertEqual(classify(PurePosixPath("src/test/x.mjs")), "unlisted")
        self.assertEqual(classify(PurePosixPath("sidepanel/DESIGN.md")), "dev")
        self.assertEqual(classify(PurePosixPath("DESIGN.md")), "unlisted")
        self.assertEqual(classify(PurePosixPath("src/broker-client.js")), "runtime")
        self.assertEqual(classify(PurePosixPath("src/tool-classes.mjs")), "runtime")
        self.assertEqual(classify(PurePosixPath("src/public-suffix-list.mjs")), "runtime")
        self.assertEqual(classify(PurePosixPath("tools/build-public-suffix-list.mjs")), "dev")
        self.assertEqual(classify(PurePosixPath("src/tools/x.mjs")), "unlisted")
        self.assertEqual(classify(PurePosixPath("toolsx/x.mjs")), "unlisted")


class RealExtensionTest(unittest.TestCase):
    """The shipped zip is exactly the allowlist; every file in extension/ is classified."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)
        self.source = ROOT / "extension"

    def test_every_source_file_is_classified(self):
        unlisted = sorted(p.relative_to(self.source).as_posix() for p in self.source.rglob("*")
                          if p.is_file() and classify(PurePosixPath(
                              p.relative_to(self.source).as_posix())) == "unlisted")
        self.assertEqual(unlisted, [], "Add each file to RUNTIME_FILES or the DEV_ONLY lists "
                                       "in scripts/package_extension.py")

    def test_archive_members_equal_the_allowlist_and_are_deterministic(self):
        first, digest = package(self.source, self.out / "a", ROOT)
        second, digest2 = package(self.source, self.out / "b", ROOT)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(digest, digest2)
        with zipfile.ZipFile(first) as z:
            names = z.namelist()
        self.assertEqual(set(names), set(RUNTIME_FILES) | {"LICENSE", "NOTICE"})
        self.assertEqual(len(names), len(RUNTIME_FILES) + 2)
        for name in names:
            self.assertFalse(name.lower().endswith(".md"), name)
            self.assertNotIn("test", PurePosixPath(name).parts, name)
        self.assertFalse(set(DEV_ONLY_FILES) & set(names))
        self.assertFalse(any(n.startswith(d + "/") for n in names for d in DEV_ONLY_DIRS))

    def test_public_suffix_list_is_attributed(self):
        # MPL-2.0 data: the shipped module names its source and licence, and NOTICE (in the zip) too.
        self.assertIn("src/public-suffix-list.mjs", RUNTIME_FILES)
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for needle in ("Public Suffix List", "Mozilla Public License, v. 2.0",
                       "https://mozilla.org/MPL/2.0/", "src/public-suffix-list.mjs"):
            self.assertIn(needle, notice)
        module = (self.source / "src/public-suffix-list.mjs").read_text(encoding="utf-8")
        self.assertIn("publicsuffix.org", module)
        self.assertIn("MPL", module)

    def test_every_runtime_reference_is_in_the_allowlist(self):
        runtime = set(RUNTIME_FILES)
        manifest = json.loads((self.source / "manifest.json").read_text(encoding="utf-8"))
        refs = {manifest["background"]["service_worker"], manifest["side_panel"]["default_path"]}
        refs |= set(manifest.get("icons", {}).values())
        refs |= set(manifest.get("action", {}).get("default_icon", {}).values()
                    if isinstance(manifest.get("action", {}).get("default_icon"), dict) else [])
        for entry in manifest.get("content_scripts", []):
            refs |= set(entry.get("js", [])) | set(entry.get("css", []))
        # Scripts injected on demand by the worker (chrome.scripting.executeScript files: [...]).
        background = (self.source / "background.js").read_text(encoding="utf-8")
        for group in re.findall(r"files:\s*\[([^\]]*)\]", background):
            refs |= set(re.findall(r"['\"]([^'\"]+)['\"]", group))
        # Side panel HTML assets and relative ES module imports of every runtime script.
        for name in RUNTIME_FILES:
            path = PurePosixPath(name)
            text = (self.source / name).read_text(encoding="utf-8") if path.suffix in (
                ".js", ".mjs", ".html") else ""
            found = re.findall(r"(?:src|href)=\"([^\"]+)\"", text) if path.suffix == ".html" else \
                re.findall(r"(?:^|\n)\s*import\s+(?:[^'\"]*?from\s+)?['\"](\.{1,2}/[^'\"]+)['\"]", text)
            for target in found:
                if re.match(r"^[a-z]+:", target):
                    continue
                parts = []
                for part in (path.parent / target).parts:
                    if part == "..":
                        parts.pop()
                    elif part != ".":
                        parts.append(part)
                refs.add("/".join(parts))
        self.assertTrue(refs, "no references found")
        self.assertEqual(sorted(refs - runtime), [], "referenced at runtime but not shipped")


if __name__ == "__main__":
    unittest.main()
