# AGENTS.md — working on Sidecar for Chrome

Instructions for coding agents (and humans) changing this repository. Sidecar is a
security product: a Hermes plugin (`plugins/atlas-sidecar-chrome/`) plus an MV3 Chrome
extension (`extension/`) that lets Hermes act in a person's signed-in Chrome. Read
`docs/architecture.md`, `docs/safety.md` and `CONTRACT-cron-mode.md` before changing
behaviour.

## Ground rules

- **Never weaken a guard to make a test or a site work.** If a real page is refused, find
  why the check is wrong for that page and fix the check precisely, keeping it fail-closed.
  Uncertain means refuse.
- **Failing test first.** Every bug fix starts with a test that fails on the old code and
  passes on the new one. Say in the commit or report how many new tests failed before.
- **Keep the security invariants** (details in `docs/safety.md`):
  - Unattended callers (`caller: cron`, and scripts, which always run as cron) act only on
    granted origins (exact host or `*.host`), only in their own profile's agent workspace,
    never wait for approval, and never touch the person's own tabs or tabs the person has
    used (trusted input, sticky activation, address-bar typing).
  - Profiles never see or touch each other's tabs, windows or grants.
  - Approvals bind the exact element/document they were shown for; a swap after approval
    does nothing (`target_changed`).
  - No page content is read before the access checks pass; refusal messages leak nothing
    about the page.
  - Sensitive fields (password, payment, one-time code, `data-private`/`data-sensitive`)
    are refused.
  - The gateway never forwards commands to a non-gateway holder of the broker port; only
    the real `hermes gateway run` process hosts the broker.
  - No arbitrary page JavaScript, no cookie access, no debugger permission. Uploads come
    only from approved folders read by the plugin, never from paths chosen by the model or
    the page.
- **New capabilities are opt-in and default off**, per profile, controlled from the genuine
  side panel by a trusted user click.
- Keep the side-panel chat fence: panel chats may use only Sidecar tools plus skill/tool
  discovery.

## Tests (all must pass before a commit)

Use Python 3.10+ (a Hermes virtualenv Python works) and Node 22+.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m pytest plugins/atlas-sidecar-chrome/tests scripts -q -p no:cacheprovider
node --test extension/test/
node --test extension/sidepanel/test/*.test.mjs
node extension/sidepanel/verify-vendor.mjs
```

New source files need the SPDX/copyright header (`scripts/test_license_headers.py`).
Open files with `encoding="utf-8"` in Python; Windows CI runs with a non-UTF-8 locale.
Fixtures must match real Chrome shapes (frame lists, documentIds, activation probes); a
fixture that disagrees with Chrome gives false greens. Fix the fixture, not the guard.

## Live checks

Unit tests are not enough for browser behaviour. Before a release, run the change in an
**isolated** Chrome for Testing profile against an **isolated** test Hermes home and
gateway on free ports (see `docs/testing.md` and `scripts/e2e_harness.mjs`). Never use the
person's own Chrome, live Hermes gateway, profiles or the default broker port for testing.
Load the extension from the packaged zip, not the source tree, so results bind to the
build. Include negative rows (user tab, used tab, ungranted origin, switch off) as well as
positive ones. Real sites to keep in mind:

- iframes inside shadow DOM (Reddit) are injected by Chrome but missing from
  `window.frames`;
- modals often sit in `pointer-events:none` wrappers with `pointer-events:auto` inside,
  and duplicate the background's controls under `aria-hidden` (X compose);
- reads may hit a tab that is still loading or has just replaced its document;
- reloading/updating the extension clears session-held tab provenance, so existing agent
  tabs become `tab_unverifiable` until closed.

## Versions and releases

- Bump `extension/manifest.json` and/or `plugins/atlas-sidecar-chrome/plugin.yaml` for any
  change to that component, and add a `CHANGELOG.md` entry (what broke, why, what changed,
  what stays refused, tests).
- CI's release-binding job runs `scripts/release_manifest.py --require-receipts`: the
  extension zip and plugin tree of the commit must match a receipt in
  `scripts/release_receipts.json`. Freeze the code, run the live check on that exact build,
  then commit the receipt. Receipts must not contain hostnames, user names, local paths or
  secrets.
- Do not tag, publish a release, change repository visibility or submit catalog entries
  without the maintainer's explicit approval.

## Reporting

Report what actually ran: test counts, live rows (pass/fail), hashes, commits, CI result,
and residual risks. Keep "tested on a fixture" separate from "tested on the real site", and
"ready" separate from "deployed".
