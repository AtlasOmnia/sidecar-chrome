# release/

Generated release records. Everything in this folder except this README is
ignored by Git: a manifest describes one commit and is regenerated, never
edited by hand.

```sh
python3 scripts/release_manifest.py                      # HEAD -> release/MANIFEST.json
python3 scripts/release_manifest.py --commit <sha>       # any commit
python3 scripts/release_manifest.py --require-receipts   # exit 1 unless receipts tested these exact hashes
```

Use Python 3.10 or newer, with `git` on `PATH`.

`MANIFEST.json` holds, for one commit:

- `commit` (full SHA) and `commitDate`;
- `plugin.files`: every tracked file under `plugins/atlas-sidecar-chrome/` with
  its SHA-256 and size, and `plugin.treeSha256`, the SHA-256 of the lines
  `<sha256>  <path>\n` sorted by path;
- `extension.zipSha256`: the extension zip built from that commit's
  `extension/`, `LICENSE` and `NOTICE` by that commit's own
  `scripts/package_extension.py` (deterministic: the same commit always gives
  the same zip);
- `receipts` and `testedBy`: how the hashes each receipt in
  `scripts/release_receipts.json` recorded compare with these. `testedBy`
  lists the receipts that tested this exact extension zip
  (`extensionZipExact`; `extensionZipAbbreviated` when the receipt printed the
  hash abbreviated) and this exact plugin tree (`pluginTree`: a recorded
  `pluginTreeSha256`, or the receipt tested this very commit);
  `pluginFilesPartial` names receipts whose recorded per-file hash prefixes all
  match but which recorded no whole-tree hash;
- `catalog.sha`: `TODO` in this repository. The entry submitted for the Hermes
  plugin catalog pins the published commit, which must be this manifest's
  `commit`.

Everything is computed from the commit's Git objects (`git archive`), not from
the working tree, so uncommitted changes never enter a manifest.

**What a manifest does not do.** Checksums show integrity, not who built the
files: release signing/attestation is a separate open item. A receipt is
evidence about the build it recorded; a manifest only says whether the hashes
match. When a new live run is made, record the manifest's
`extension.zipSha256` and `plugin.treeSha256` in its receipt and add an entry
to `scripts/release_receipts.json`, so the release commit's manifest can show
an exact match for both.
