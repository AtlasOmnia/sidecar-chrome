# Sidecar for Chrome

by Atlas Omnia

Sidecar for Chrome lets Hermes work in your own signed-in Chrome: read pages, click, type, manage tabs, and chat in Chrome's side panel. Its local approval modes and Pause control browser actions. Site grants constrain unattended work; they are prompt exemptions, not an origin sandbox, for attended chat.

This directory is the Hermes plugin (`atlas-sidecar-chrome`, toolset `sidecar-chrome`, 48 `chrome_*` tools). It uses Python's standard library plus Hermes's own `hermes_yaml.safe_load`, not a separately required PyYAML package. The companion **Chrome extension** is installed manually; Hermes does not install it. See the repository [README](../../README.md) for the full setup and limitations.

Platforms: macOS and Windows. Linux and WSL forwarding are untested.

## Requirements and compatibility

- Google Chrome 140 or later, on the same computer as Hermes.
- Hermes Agent 0.23.1 or later with a configured model and running gateway (`hermes gateway run`). The plugin must load in that gateway (`plugins.isolation: in_process`); CLI-only chats do not host its broker.
- **Known model-route limitation:** integration is tested against Hermes v0.23.5. At upstream snapshot `4bb614c8a4af8cb9b08652aaf089b98efa3cbf69`, removal of the private `_API_KEY_BASE_URL_RESOLVERS` lookup leaves affected routes unknown. Local-model-only mail content is then refused and route/cron diagnostics are incomplete. This fail-closed compatibility issue is separate from the corrected YAML loading; current-main compatibility is not claimed. Do not disable the checks to bypass it. Supported public runtime lookups are requested in [Hermes issue #163134](https://github.com/NousResearch/hermes-agent/issues/163134).

## Install

**1. Install the plugin.** From the Hermes plugin catalog, once the listing is live:

```sh
hermes plugins install atlas-sidecar-chrome --enable
```

Or directly from GitHub (follows the default branch rather than the catalog's exact pin):

```sh
hermes plugins install https://github.com/AtlasOmnia/sidecar-chrome#plugins/atlas-sidecar-chrome --enable
```

Start the intended gateway, or restart it separately after reviewing active work.

**2. Load the companion extension from this source revision.** For the new always-confirm downloaded-file behavior, build the repository with `python3 scripts/package_extension.py` (macOS) or `py scripts\package_extension.py` (Windows), or load its `extension/` directory directly. Use the same source revision as the plugin. Local packages still have manifest version 0.4.6.2: identify them by source revision and checksum, not version alone.

The **published 0.4.6.2 ZIP predates these source fixes**. In that older ZIP, YOLO opens downloaded files without asking. Downloading it from [Releases](https://github.com/AtlasOmnia/sidecar-chrome/releases) does not apply this new approval policy. Published archives are unsigned and unattested; `SHA256SUMS` verifies byte integrity, not publisher identity.

Keep the source or extracted extension in a permanent folder. In `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select the folder containing `manifest.json`. There is no Chrome Web Store installation or automatic update. Enterprise policy may block unpacked extensions.

**3. Pair.** In a Hermes chat of the intended profile, run `/sidecar-chrome pair`, enter its code in Sidecar's panel within 10 minutes, and choose **Pair**. Keep codes private. Other profiles request `/sidecar-chrome link <name>` and require **Allow** in Chrome.

**4. Check.** `/sidecar-chrome doctor` reports pairing, gateway, profile and cron setup without changing state; model-route output is subject to the compatibility limitation above.

Panel chat is optional and needs the same gateway's loopback API server and `API_SERVER_KEY`; the [root README](../../README.md#2-enable-panel-chat-optional) gives the setup. The key stays in Hermes and is forwarded only after the plugin proves listener ownership; it is never sent to Chrome.

## Controls and tools

- **Approvals:** Ask for risky actions is the default. Ordinary reads do not usually prompt; special sharing warnings may. Pause blocks every browser tool.
- **YOLO:** skips ordinary action and cross-site read-to-write prompts. User-tab sharing/activation warnings still ask. **Every downloaded-file open requires fresh, target-bound panel approval in every mode**, including YOLO. Site grants never authorize it; unattended callers are refused rather than opening automatically.
- **Opening files is not sandboxed:** OS handlers may launch applications or execute code outside Chrome. The approval binds Chrome's download metadata, not a hash of the file's contents.
- **Cron/scripts:** granted sites and owned agent tabs by default; operations needing approval return `needs_approval` rather than wait. Scripts require a separate opt-in. Grants are not a machine-wide policy.
- **Outlook mail tools:** read and draft in designated lanes; never send. Creating compose can already create a server-side draft. Approved PDF attachments come from configured folders; uncertain uploads must not be retried automatically.
- No arbitrary page JavaScript evaluation tool, debugger permission, telemetry or self-updater.

## Verification boundaries

The catalog-review fixes have automated and independent source/fixture checks. Download-open tests use an inert Chrome API and mini-DOM panel, not native OS handlers or a live Chrome approval gesture. Earlier release/live receipts remain attached to the builds they tested; they are not new acceptance evidence for this source revision. See [Testing](../../docs/testing.md) and the [changelog](../../CHANGELOG.md).

## Safety and license

Read [SECURITY.md](../../SECURITY.md), [safety](../../docs/safety.md) and [privacy](../../docs/privacy.md). Page content and chats may reach Hermes history and the configured model provider. Field redaction is heuristic; screenshots are not redacted. Processes running as your OS user can read Sidecar's keys. Panel tool limiting is a Hermes hook, not OS isolation, and external-agent runtimes can operate outside it.

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party notices, including the MPL-2.0 Public Suffix List. Parts are ported from Atlas Omnia's MIT-licensed Hermes for Chrome. Not affiliated with Google or Nous Research. Google Chrome is a trademark of Google LLC.
