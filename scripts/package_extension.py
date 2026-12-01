#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Build a deterministic, directly loadable unpacked-extension ZIP (stdlib only).

The archive contains exactly RUNTIME_FILES plus LICENSE and NOTICE. Every other file under the
extension source must be declared development-only (DEV_ONLY_FILES / DEV_ONLY_DIRS) or be
operating-system/cache noise (IGNORED_NAMES / IGNORED_DIRS). An unlisted file, a missing
runtime file or a symlink stops the build, so a new file is neither shipped nor dropped silently.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]

# Exact runtime members, relative to extension/. A change that adds a runtime module to the
# extension must add it here too; scripts/test_package_extension.py fails until it does.
RUNTIME_FILES = (
    "manifest.json",
    "background.js",
    "content-script.js",
    "redaction-policy.js",
    "action-policy.mjs",
    "local-action-confirmation.mjs",
    "icons/icon-16.png",
    "icons/icon-32.png",
    "icons/icon-48.png",
    "icons/icon-128.png",
    "icons/sidecar.svg",
    "src/access-controls.mjs",
    "src/adapters/index.js",  # 0.4.0 Mail Lane: site-adapter registry and the Outlook Web adapter (content scripts)
    "src/adapters/outlook-web.js",
    "src/agent-workspace.mjs",
    "src/broker-client.js",
    "src/public-suffix-list.mjs",  # generated from the Public Suffix List (MPL-2.0, see NOTICE)
    "src/refusal-fixes.mjs",  # 0.4.6: the fix each refusal names (same table as the plugin's refusal_fixes.py)
    "src/site-grants.mjs",
    "src/tool-classes.mjs",
    "src/tool-schemas.js",
    "src/validate-tool-args.js",
    "sidepanel/sidepanel.html",
    "sidepanel/sidepanel.js",
    "sidepanel/sidepanel.css",
    "sidepanel/agent-access-ui.js",
    "sidepanel/approval-commands.js",
    "sidepanel/broker.mjs",
    "sidepanel/calm-view.js",
    "sidepanel/chat-session.mjs",
    "sidepanel/local-control-ui.js",
    "sidepanel/local-control.css",
    "sidepanel/sse.mjs",
    # Vendored Omnia CSS and its provenance record (pins checked by verify-vendor.mjs).
    "sidepanel/omnia-pane.css",
    "sidepanel/omnia-tokens.css",
    "sidepanel/taskpane.css",
    "sidepanel/UPSTREAM.json",
    "sidepanel/SHA256SUMS",
)
# Development-only: present in the source tree, never shipped.
DEV_ONLY_FILES = ("EXTENSION_ID.txt", "sidepanel/DESIGN.md", "sidepanel/verify-vendor.mjs")
# tools/ holds development-only generators (for example the Public Suffix List module builder).
DEV_ONLY_DIRS = ("test", "sidepanel/test", "tools")
# Noise that may appear in any checkout; never shipped, never an error.
IGNORED_NAMES = frozenset({".DS_Store", "Thumbs.db", "desktop.ini"})
IGNORED_DIRS = frozenset({"__pycache__", "node_modules", ".pytest_cache", ".cache"})
LEGAL_FILES = ("LICENSE", "NOTICE")
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def _under(rel: PurePosixPath, directory: str) -> bool:
    parts = PurePosixPath(directory).parts
    return rel.parts[:len(parts)] == parts


def classify(rel: PurePosixPath, runtime=RUNTIME_FILES, dev_only_files=DEV_ONLY_FILES,
             dev_only_dirs=DEV_ONLY_DIRS) -> str:
    """'runtime', 'dev' (declared development-only), 'ignored' (noise) or 'unlisted'."""
    if rel.name in IGNORED_NAMES or any(part in IGNORED_DIRS for part in rel.parts):
        return "ignored"
    if any(_under(rel, d) for d in dev_only_dirs) or rel.as_posix() in dev_only_files:
        return "dev"
    if rel.as_posix() in runtime:
        return "runtime"
    return "unlisted"


def collect(source: Path, runtime=RUNTIME_FILES, dev_only_files=DEV_ONLY_FILES,
            dev_only_dirs=DEV_ONLY_DIRS) -> dict[str, bytes]:
    """Read exactly the runtime files; refuse unlisted files, symlinks and missing runtime files."""
    if len(set(runtime)) != len(runtime):
        raise ValueError("Runtime allowlist has duplicates")
    members: dict[str, bytes] = {}
    unlisted: list[str] = []
    for path in sorted(source.rglob("*")):
        rel = PurePosixPath(path.relative_to(source).as_posix())
        if classify(rel, runtime, dev_only_files, dev_only_dirs) in ("ignored", "dev"):
            continue
        # A symlink, or anything reached through one, is never shipped and never silently skipped.
        if path.is_symlink() or any(p.is_symlink() for p in path.parents if source in p.parents):
            raise ValueError(f"Symlink in extension source: {rel}")
        if path.is_dir():
            continue
        if rel.as_posix() in runtime:
            members[rel.as_posix()] = path.read_bytes()
        else:
            unlisted.append(rel.as_posix())
    if unlisted:
        raise ValueError("Unlisted file(s) in extension source (add to RUNTIME_FILES or "
                         "DEV_ONLY_FILES/DEV_ONLY_DIRS): " + ", ".join(unlisted))
    missing = sorted(set(runtime) - set(members))
    if missing:
        raise ValueError("Runtime file(s) missing from extension source: " + ", ".join(missing))
    return members


def package(source: Path, out_dir: Path, legal_dir: Path = ROOT, runtime=RUNTIME_FILES,
            dev_only_files=DEV_ONLY_FILES, dev_only_dirs=DEV_ONLY_DIRS) -> tuple[Path, str]:
    source, out_dir, legal_dir = source.resolve(), out_dir.resolve(), legal_dir.resolve()
    if out_dir == source or source in out_dir.parents:
        raise ValueError("Output directory must be outside the extension source")
    if any(name in runtime for name in LEGAL_FILES):
        raise ValueError("LICENSE/NOTICE are added by the packager, not taken from the extension")
    manifest_path = source / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("manifest.json must not be a symlink")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    version = manifest.get("version", "")
    if not isinstance(version, str) or not re.fullmatch(r"\d+(?:\.\d+){0,3}", version):
        raise ValueError("Manifest version must have 1–4 numeric components")
    if any(int(part) > 65535 or (len(part) > 1 and part.startswith("0"))
           for part in version.split(".")) or not any(int(p) for p in version.split(".")):
        raise ValueError("Manifest version is outside Chrome's supported format")

    members = collect(source, runtime, dev_only_files, dev_only_dirs)
    for name in LEGAL_FILES:
        if name in members:
            raise ValueError(f"Reserved archive member in extension source: {name}")
        legal = legal_dir / name
        if legal.is_symlink():
            raise ValueError(f"{name} must not be a symlink")
        members[name] = legal.read_bytes()

    out_dir.mkdir(parents=True, exist_ok=True)
    archive = out_dir / f"sidecar-chrome-extension-{version}.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as output:
        for name, data in sorted(members.items()):
            info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
            info.create_system = 3  # POSIX fields on every build host
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_STORED
            output.writestr(info, data)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (out_dir / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n", encoding="ascii", newline="\n")
    return archive, digest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the deterministic Sidecar extension ZIP.")
    parser.add_argument("--source", type=Path, default=ROOT / "extension")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    archive, digest = package(args.source, args.out_dir)
    print(f"{digest}  {archive}")


if __name__ == "__main__":
    main()
