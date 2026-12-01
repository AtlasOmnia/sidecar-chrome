#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Write release/MANIFEST.json: what one commit releases and which test receipts tested exactly that.

For one commit (default HEAD) the manifest records, from the commit's Git objects (never the
working tree):
- every tracked file under plugins/atlas-sidecar-chrome/ with its SHA-256 and size, and
  pluginTreeSha256 = SHA-256 of the lines "<sha256>  <path>\\n" sorted by path;
- the extension zip built from that commit's extension/, LICENSE and NOTICE by that commit's own
  scripts/package_extension.py (deterministic), with its SHA-256;
- for every receipt in scripts/release_receipts.json, how the hashes it recorded compare with these,
  and the ids of the receipts that tested these exact hashes;
- the catalog's sha (TODO in this repository; the submitted catalog entry pins the published commit, which
  must equal this commit).

Checksums show integrity, not who built the files: release signing/attestation is a separate open
item. Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = "plugins/atlas-sidecar-chrome"
CATALOG = "catalog/atlas-sidecar-chrome.yaml"
PACKAGER = "scripts/package_extension.py"
EXPORT_PATHS = (PLUGIN_DIR, "extension", "LICENSE", "NOTICE", PACKAGER, CATALOG)
REQUIRED_PATHS = (PLUGIN_DIR, "extension", "LICENSE", "NOTICE", PACKAGER)
DEFAULT_RECEIPTS = ROOT / "scripts" / "release_receipts.json"
DEFAULT_OUT = ROOT / "release" / "MANIFEST.json"

FULL_HASH = re.compile(r"[0-9a-f]{64}")
ABBREVIATED_HASH = re.compile(r"([0-9a-f]{6,63})\u2026([0-9a-f]{4,63})")
PREFIX = re.compile(r"[0-9a-f]{8,64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
# Dotted semantic versions are allowed in descriptive receipt ids (not filesystem paths).
RECEIPT_ID = re.compile(r"[a-z0-9][a-z0-9.-]{1,62}")
OPEN_ITEMS = (
    "Release signing/attestation is not performed: checksums show integrity, not origin.",
    "The repository catalog sha is TODO; the submitted catalog entry pins the published commit, which must equal "
    "this manifest's commit.",
)


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout


def resolve_commit(repo: Path, rev: str) -> str:
    sha = git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}").decode().strip()
    if not COMMIT.fullmatch(sha):
        raise ValueError(f"Not a commit: {rev}")
    return sha


def _exists(repo: Path, commit: str, path: str) -> bool:
    return subprocess.run(["git", "-C", str(repo), "cat-file", "-e", f"{commit}:{path}"],
                          capture_output=True).returncode == 0


def export(repo: Path, commit: str, dest: Path) -> None:
    """Extract the release paths of `commit` (git archive: tracked files only) into `dest`."""
    missing = [p for p in REQUIRED_PATHS if not _exists(repo, commit, p)]
    if missing:
        raise ValueError("Commit lacks release path(s): " + ", ".join(missing))
    paths = [p for p in EXPORT_PATHS if p in REQUIRED_PATHS or _exists(repo, commit, p)]
    data = git(repo, "archive", "--format=tar", commit, "--", *paths)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise ValueError(f"Unsafe archive member: {member.name}")
            if member.isdir():
                (dest / name).mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target = dest / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
            else:   # a link or device is never part of a release
                raise ValueError(f"Not a regular file in the release paths: {member.name}")


def plugin_files(tree: Path) -> list[dict]:
    files = []
    for path in sorted((tree / PLUGIN_DIR).rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            files.append({"path": path.relative_to(tree).as_posix(),
                          "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    if not files:
        raise ValueError("No plugin files at the commit")
    return sorted(files, key=lambda f: f["path"])


def tree_digest(files: list[dict]) -> str:
    lines = "".join(f"{f['sha256']}  {f['path']}\n" for f in sorted(files, key=lambda f: f["path"]))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def build_extension(tree: Path, out_dir: Path) -> dict:
    """Package the exported extension with the exported (same-commit) packager."""
    spec = importlib.util.spec_from_file_location(f"_release_packager_{id(tree)}", tree / PACKAGER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    archive, digest = module.package(tree / "extension", out_dir, tree)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise ValueError("Packager digest does not match the archive")
    with zipfile.ZipFile(archive) as built:
        members = len(built.namelist())
    return {"zip": archive.name, "zipSha256": digest, "members": members}


def _version(tree: Path) -> dict:
    manifest = json.loads((tree / "extension" / "manifest.json").read_text(encoding="utf-8"))
    plugin_yaml = tree / PLUGIN_DIR / "plugin.yaml"
    match = re.search(r"(?m)^version:\s*[\"']?([^\"'\s#]+)", plugin_yaml.read_text(encoding="utf-8")) \
        if plugin_yaml.is_file() else None
    return {"extension": manifest.get("version"), "plugin": match.group(1) if match else None}


def _catalog_sha(tree: Path):
    catalog = tree / CATALOG
    if not catalog.is_file():
        return None
    match = re.search(r"(?m)^sha:\s*[\"']?([^\"'\s#]+)", catalog.read_text(encoding="utf-8"))
    return match.group(1) if match else None


def load_receipts(path: Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    receipts = data.get("receipts") if isinstance(data, dict) else None
    if not isinstance(receipts, list):
        raise ValueError("Receipts file needs a 'receipts' list")
    seen = set()
    for receipt in receipts:
        rid = receipt.get("id") if isinstance(receipt, dict) else None
        if not isinstance(rid, str) or not RECEIPT_ID.fullmatch(rid) or rid in seen:
            raise ValueError(f"Bad or duplicate receipt id: {rid!r}")
        seen.add(rid)
        tested = receipt.get("tested")
        if not isinstance(tested, dict):
            raise ValueError(f"{rid}: 'tested' must be an object")
        for key in ("extensionZipSha256",):
            value = tested.get(key)
            if value is not None and not (FULL_HASH.fullmatch(value) or ABBREVIATED_HASH.fullmatch(value)):
                raise ValueError(f"{rid}: {key} must be 64 hex digits or 'prefix…suffix'")
        for key in ("pluginTreeSha256", "snapshotTarSha256", "snapshotTreeSha256", "receiptSha256"):
            value = tested.get(key)
            if value is not None and not FULL_HASH.fullmatch(value):
                raise ValueError(f"{rid}: {key} must be 64 hex digits")
        for key in ("commit", "baseCommit"):
            value = tested.get(key)
            if value is not None and not COMMIT.fullmatch(value):
                raise ValueError(f"{rid}: {key} must be a full 40-digit commit")
        prefixes = tested.get("pluginFileSha256Prefixes", {})
        if not isinstance(prefixes, dict) or not all(
                isinstance(k, str) and k.startswith(PLUGIN_DIR + "/") and isinstance(v, str) and PREFIX.fullmatch(v)
                for k, v in prefixes.items()):
            raise ValueError(f"{rid}: pluginFileSha256Prefixes must map plugin paths to hex prefixes")
    return receipts


def match_hash(recorded, actual: str) -> str:
    """'exact', 'abbreviated' (prefix…suffix agrees), 'differs' or 'not recorded'."""
    if recorded is None:
        return "not recorded"
    if recorded == actual:
        return "exact"
    abbreviated = ABBREVIATED_HASH.fullmatch(recorded)
    if abbreviated and actual.startswith(abbreviated.group(1)) and actual.endswith(abbreviated.group(2)):
        return "abbreviated"
    return "differs"


def compare(receipt: dict, commit: str, files: list[dict], tree_sha: str, zip_sha: str) -> dict:
    tested = receipt["tested"]
    by_path = {f["path"]: f["sha256"] for f in files}
    prefixes = tested.get("pluginFileSha256Prefixes", {})
    prefix_hits = sum(1 for path, prefix in prefixes.items() if by_path.get(path, "").startswith(prefix))
    if tested.get("pluginTreeSha256") is not None:
        plugin = match_hash(tested["pluginTreeSha256"], tree_sha)
    elif tested.get("commit") == commit:
        plugin = "same commit"
    elif prefixes:
        plugin = "partial: %d of %d recorded file hash prefixes match" % (prefix_hits, len(prefixes))
    else:
        plugin = "not recorded"
    return {
        "id": receipt["id"],
        "date": receipt.get("date"),
        "result": receipt.get("result"),
        "tested": tested,
        "extensionZip": match_hash(tested.get("extensionZipSha256"), zip_sha),
        "plugin": plugin,
        "allRecordedPluginPrefixesMatch": bool(prefixes) and prefix_hits == len(prefixes),
    }


def build_manifest(repo: Path = ROOT, rev: str = "HEAD", receipts: list[dict] | None = None) -> dict:
    repo = Path(repo)
    commit = resolve_commit(repo, rev)
    with tempfile.TemporaryDirectory(prefix="sidecar-release-") as temp:
        tree, out = Path(temp) / "tree", Path(temp) / "out"
        tree.mkdir()
        export(repo, commit, tree)
        files = plugin_files(tree)
        extension = build_extension(tree, out)
        version = _version(tree)
        catalog_sha = _catalog_sha(tree)
    tree_sha = tree_digest(files)
    results = [compare(r, commit, files, tree_sha, extension["zipSha256"]) for r in (receipts or [])]
    return {
        "schema": 1,
        "name": "atlas-sidecar-chrome",
        "version": version,
        "commit": commit,
        "commitDate": git(repo, "show", "-s", "--format=%cI", commit).decode().strip(),
        "source": "git objects of the commit (git archive), not the working tree",
        "plugin": {"dir": PLUGIN_DIR, "files": files, "fileCount": len(files), "treeSha256": tree_sha,
                   "treeSha256Format": "sha256 of '<sha256>  <path>\\n' lines sorted by path"},
        "extension": extension,
        "catalog": {"path": CATALOG, "sha": catalog_sha, "pinnedToThisCommit": catalog_sha == commit},
        "receipts": results,
        "testedBy": {
            "extensionZipExact": [r["id"] for r in results if r["extensionZip"] == "exact"],
            "extensionZipAbbreviated": [r["id"] for r in results if r["extensionZip"] == "abbreviated"],
            "pluginTree": [r["id"] for r in results if r["plugin"] in ("exact", "same commit")],
            "pluginFilesPartial": [r["id"] for r in results if r["allRecordedPluginPrefixesMatch"]
                                   and r["plugin"] not in ("exact", "same commit")],
        },
        "openItems": list(OPEN_ITEMS),
    }


def release_gaps(manifest: dict) -> list[str]:
    """What keeps this manifest from being bound to receipts: empty when an exact match exists for both."""
    gaps = []
    if not manifest["testedBy"]["extensionZipExact"]:
        gaps.append("no receipt recorded this exact extension zip SHA-256")
    if not manifest["testedBy"]["pluginTree"]:
        gaps.append("no receipt recorded this exact plugin tree (pluginTreeSha256 or the same commit)")
    return gaps


def write_manifest(manifest: dict, out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return out


def main(argv=None) -> int:
    if sys.version_info < (3, 10):
        print("release_manifest.py needs Python 3.10 or newer (the packager does)", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description="Write release/MANIFEST.json for one commit.")
    parser.add_argument("--commit", default="HEAD", help="commit or revision (default HEAD)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--receipts", type=Path, default=DEFAULT_RECEIPTS)
    parser.add_argument("--repo", type=Path, default=ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--require-receipts", action="store_true",
                        help="exit 1 unless receipts recorded this exact extension zip and plugin tree")
    args = parser.parse_args(argv)
    manifest = build_manifest(args.repo, args.commit, load_receipts(args.receipts))
    if args.commit == "HEAD" and git(args.repo, "status", "--porcelain", "--untracked-files=no").strip():
        print("note: the working tree has uncommitted changes; the manifest describes the commit only",
              file=sys.stderr)
    out = write_manifest(manifest, args.out)
    print(f"{manifest['commit']}  extension {manifest['extension']['zipSha256']}  "
          f"plugin tree {manifest['plugin']['treeSha256']}  -> {out}", flush=True)
    gaps = release_gaps(manifest)
    for gap in gaps:
        print("gap: " + gap, file=sys.stderr)
    return 1 if args.require_receipts and gaps else 0


if __name__ == "__main__":
    sys.exit(main())
