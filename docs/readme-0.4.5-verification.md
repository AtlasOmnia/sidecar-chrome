# README and screenshot verification — 0.4.5

This is a documentation and synthetic-fixture refresh, not a new release qualification or real-mail acceptance run.

## Observed checks

- macOS Python suite: 456 passed, 16 skipped, 227 subtests passed (`pytest plugins/atlas-sidecar-chrome/tests scripts -q -p no:cacheprovider`).
- Extension Node suite: 1043 passed; side-panel suite: 43 passed.
- All three vendored CSS pins passed; the integration harness passed `node --check`.
- README/changelog local links: 19 checked. No removed README-anchor references found in the tracked tree.
- Tree-wide text scan found no remaining private test identifiers or personal host/path strings after allowing the intended publisher and `atlas-sidecar-chrome` product identifier. This bounded scan is not a security review or a scan of Git history.
- Native comparison checked against the official browser guide and toolsets reference, plus Hermes source `a428f5344f7`, including browser execution, profile/CDP configuration, credential vault and toolset definitions. Native Hermes supports CDP attachment and opt-in real-profile snapshots; the README explicitly credits both.

## Images

Both final PNGs were inspected with vision: light mode, legible controls, no private account data, real personal names, email, machine names or filesystem paths. PNG metadata was removed.

- `images/sidecar-chrome-teaser.png`: 1280 × 900. Fictional example.com project page and a genuine 0.4.5 side panel, composed side by side. Chat text is staged. The approval card came from a real signed `chrome_type_into_field` call through the isolated gateway; Deny returned `denied`. No model call or page submission was made. Chat viewport height and scroll height both measured 520 pixels, with no hidden conversation overflow.
- `images/sidecar-chrome-approvals.png`: 400 × 465. Genuine light-mode settings showing all three approval choices.

The capture used Chrome for Testing 156, fresh disposable browser profiles, a copied extension and a separate throwaway Hermes home outside the live Hermes root. A dedicated loopback broker port was used; neither the live browser/debugging endpoint nor live gateway was used. The owned browser and gateway were stopped. Protected live config and launcher byte hashes stayed unchanged.

## Evidence boundary

Generic fixture replacements include a plugin test file. The release-manifest plugin hash includes tests, so prior exact-plugin-tree receipts do not describe this refreshed tree, even though plugin runtime code is unchanged. A new receipt may bind only the observed local suites above to this tree; it must not re-label the older cross-platform or real-Outlook observations as new tests. The extension runtime archive remains unchanged. Public distribution, privacy/security review, release signing and publishing are separate decisions; nothing was pushed.
