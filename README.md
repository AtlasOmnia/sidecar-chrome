# Sidecar for Chrome

**Hermes Agent, in your Chrome side panel.** By Atlas Omnia · **0.4.6.2**

Sidecar for Chrome is a Hermes Agent plugin and companion Chrome extension that lets Hermes work in your own signed-in Chrome, with chat and action approvals in Chrome's side panel. Read pages, find controls, navigate, type, capture screenshots and upload approved files without moving your browsing into a separate automation session. Use it from the panel, your Hermes chats, scheduled jobs or deterministic scripts; the local gateway connects the two components without a native messaging host, MCP bridge or Node service.

![Sidecar for Chrome: a fictional example page beside the real side panel, with chat and an approval card](docs/images/sidecar-chrome-teaser.png)

*Staged demonstration with synthetic content in an isolated Chrome for Testing. Page and real side-panel captures are composed side by side; no real account or model conversation is shown.*

## Native Hermes browser tools vs Sidecar for Chrome

Sidecar adds a browser-local interface and policy layer; it is not the only way Hermes can use your logins. Native Hermes also supports your own browser over CDP and an opt-in copy of your real browser profile.

| Capability | Native Hermes browser tools | Sidecar for Chrome |
| --- | --- | --- |
| Which browser it drives | Separate headless local Chromium by default; cloud and Lightpanda options. Can attach to your running browser via CDP, or launch a managed copy of your real profile. | Your running Chrome profile through an extension; no CDP/debugging port or profile copy required. |
| Sign-ins and cookies | Fresh profile by default. Persistent profiles, real-profile snapshots, CDP attachment and provider-dependent cloud profiles can retain logins. | Uses the sign-ins already present in the Chrome profile you pair. |
| Sites needing login or 2FA | Supported through existing sessions, manual sign-in in headed mode, or the credential vault, including saved authenticator codes. | Use your existing session; complete login/2FA yourself in Chrome. Sensitive-field actions still ask; no unattended bypass. |
| Human approvals per action | General Hermes security and vault consent apply; the native browser toolset does not implement Sidecar's per-browser-action approval cards. | Ask for everything, Ask for risky actions (default), or YOLO, with local approval cards and Pause. Ordinary reads do not ask in either Ask mode; special sharing guards still apply. |
| Per-site grants per Hermes profile | No equivalent Sidecar-style grant policy in the native browser toolset; other security/network controls are available. | Grants managed by you in the panel. An origin boundary for unattended work; prompt exemptions, not an origin sandbox, for attended chat. |
| Chrome side-panel chat | Hermes has its own chat surfaces, but the native browser toolset supplies no Chrome side-panel chat. | Chat, approvals, settings and decision history alongside the page. |
| Cron and unattended use | Supported with the browser toolset and usable sessions/vault credentials; no Sidecar workspace/grant rules. | Requires a connected gateway/extension and granted origins; own agent tabs by default. Requests needing a person fail instead of waiting. Scripts require a separate opt-in. |
| Mail drafting lanes (never send) | Browser automation can operate mail sites; other Hermes skills/connectors can draft or send mail. The native browser toolset has no dedicated never-send mail lane. | Read/draft lanes with an Outlook on the web adapter, optional expected-account binding, dedicated mail tools and no send operation. Generic page writes are blocked in the lane. |
| File uploads from approved folders | Possible through browser/CDP or other tools; no equivalent Sidecar `upload_dirs` folder-set approval gate in the native browser toolset. | Gateway validates files against approved `upload_dirs`; uploads ask unless explicitly allowed for unattended own-tab work on granted sites. |
| Local-model-only enforcement | Hermes supports local models; selecting one is not a browser-site-specific endpoint allowlist. | Optional mail-site model-endpoint allowlist checks the profile's model routes; other Hermes tools are outside this browser gate. |
| Visibility | Headless by default; headed mode and CDP attachment let you watch. | Visible in your Chrome, with separate agent windows by default. Background tabs may need opening to watch; this is not a guarantee against Chrome raising a window. |

Verified against the official [browser guide](https://hermes-agent.nousresearch.com/docs/user-guide/features/browser) and [toolsets reference](https://hermes-agent.nousresearch.com/docs/reference/toolsets-reference), and Hermes source at `a428f5344f7`: `tools/browser_use_cli.py`, `tools/browser_session*.py`, `tools/browser_launcher.py`, `tools/browser_vault_tool.py` and `toolsets.py`. These describe the native toolset, not every plugin, MCP server or custom policy Hermes can use.

## Key features

- **Side-panel chat:** work beside the page, using the paired Hermes profile's model and history. Browser tools also work independently of panel chat.
- **Local action controls:** Ask for everything / Ask for risky actions / YOLO, one-time approval cards, a decision log and Pause. “Everything” refers to actions, not ordinary reads.
- **Per-profile access:** link Hermes profiles to a paired Chrome and grant sites separately. Remove links or grants in the panel.
- **Agent tabs vs your tabs:** separate per-profile agent windows by default; unattended use of your tabs requires an explicit option. Observed user-used or unverifiable agent tabs are quarantined from unattended work.
- **Cron jobs and scripts:** `chrome_ready` checks connectivity and grants without reading page content. A stdlib script client supports model-free jobs, with separate script permission.
- **Read and draft mail lanes:** Outlook on the web adapter with list/search/open and draft new/reply/update/save/readback tools. **Drafts are never sent by the lane**; opening compose can already create a server-side draft. Approved PDF attachments come from `upload_dirs` (up to 10 MiB).
- **Optional local-model-only mail policy:** allowlist the model endpoints used by a mail profile, alongside an expected signed-in account. This is a browser-operation guard, not a machine-wide network sandbox.
- **Uploads:** approved local media files for generic uploads, PDFs for mail drafts, with source validation and visible upload permission. A changed approved-folder set resets unattended-upload consent.

See [CHANGELOG.md](CHANGELOG.md) for version history and detailed operational notes, and [testing evidence](docs/testing.md) for the scope and limitations of acceptance runs.

## Install on macOS and Windows

Requirements: **Chrome 140+**, **Hermes Agent 0.23.1+** with plugin lifecycle/command support, a configured model, and a local gateway on the same computer as Chrome. Native Windows is supported; a WSL-to-Windows or network-forwarded setup is not covered. Use `hermes -p <profile> …` consistently when installing into a named profile.

**Distribution status:** published extension archives and their `SHA256SUMS` are on [Releases](https://github.com/AtlasOmnia/sidecar-chrome/releases). The source branch includes catalog-review fixes that are **not in the published 0.4.6.2 release**: the plugin uses Hermes's own YAML loader, and the extension requires fresh approval for every downloaded-file open, including YOLO. To use the new extension behavior, build this source revision or load its `extension/` directory; downloading the older release ZIP does not apply it. Local builds still carry the 0.4.6.2 manifest version—identify them by their source revision and checksum, not the version alone. Install the plugin from the Hermes plugin catalog (`hermes plugins install atlas-sidecar-chrome`) once the listing is live, or directly from GitHub as below.

**Model-route compatibility:** the YAML correction is verified without PyYAML using Hermes's real loader at the declared 0.23.1 floor, Hermes v0.23.5, and upstream snapshot `4bb614c8a4af8cb9b08652aaf089b98efa3cbf69`. Full plugin integration tests passed against 0.23.5. At that upstream snapshot, the private provider lookup `_API_KEY_BASE_URL_RESOLVERS` used by the unchanged route resolver is absent: affected model routes remain unknown, local-model-only mail operations refuse content, and doctor route/cron diagnostics are incomplete. This is a known compatibility limitation, not a reason to disable those checks. Current-main compatibility is not claimed; supported public provider-endpoint and gateway-listener lookups are requested in [Hermes issue #163134](https://github.com/NousResearch/hermes-agent/issues/163134).

### 1. Install the Hermes plugin

In macOS Terminal or Windows PowerShell, from the Hermes plugin catalog once the listing is live:

```sh
hermes plugins install atlas-sidecar-chrome --enable
```

or directly from GitHub:

```sh
hermes plugins install https://github.com/AtlasOmnia/sidecar-chrome#plugins/atlas-sidecar-chrome --enable
```

This installs the plugin only. It must load in the gateway process (`plugins.isolation: in_process`).

### 2. Enable panel chat (optional)

Browser tools do not require panel chat. For chat, enable Hermes's loopback API server in the same profile:

```sh
hermes config set API_SERVER_ENABLED true
```

**Retain an existing `API_SERVER_KEY`.** Only if that profile has none, generate one:

macOS:
```sh
hermes config set API_SERVER_KEY "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Windows PowerShell (with Python installed as `py`):
```powershell
hermes config set API_SERVER_KEY (py -c "import secrets; print(secrets.token_urlsafe(32))")
```

Keep `API_SERVER_HOST` at `127.0.0.1`. The forwarding port defaults to 8642; if you use another port, match it with:

```sh
hermes config set plugins.entries.atlas-sidecar-chrome.settings.api_server_port 8642
```

The key stays in Hermes's secret store, never Chrome. Sidecar forwards it only after verifying that the API listener belongs to the same gateway. See the [Hermes API server guide](https://hermes-agent.nousresearch.com/docs/user-guide/features/api-server).

Start `hermes gateway run`. If the intended gateway is already running, restart it from a separate terminal after reviewing active work. CLI-only chats do not host Sidecar's broker. Keep both listeners loopback-only.

### 3. Load the extension

**For the new always-confirm download-open behavior, build this source revision or load its `extension/` directory directly, as described below.** The published `sidecar-chrome-extension-0.4.6.2.zip` from [Releases](https://github.com/AtlasOmnia/sidecar-chrome/releases) predates this fix: in that older ZIP, YOLO opens downloaded files without a prompt. If installing that historical release, get its matching `SHA256SUMS` and check the archive before extracting:

```sh
# macOS
shasum -a 256 sidecar-chrome-extension-0.4.6.2.zip
```

```powershell
# Windows
Get-FileHash .\sidecar-chrome-extension-0.4.6.2.zip -Algorithm SHA256
```

Compare with `SHA256SUMS`. Checksums verify integrity, not publisher identity: releases are **unsigned, without attestations**.

Extract into a permanent folder. In `chrome://extensions`, enable **Developer mode**, choose **Load unpacked**, and select the folder containing `manifest.json`. Pin Sidecar and open its side panel. There is no Chrome Web Store install or automatic update; enterprise policy may block unpacked extensions.

From a source checkout, build with `python3 scripts/package_extension.py` on macOS or `py scripts\package_extension.py` on Windows (Python 3.10+), or load `extension/` directly. A local build is not a published release.

### 4. Pair locally

Run `/sidecar-chrome pair [name]` in a Hermes chat of the intended profile. Enter the code in Sidecar's panel within 10 minutes and select **Pair**. The panel's Advanced port must match the printed broker port (default 8670). A gateway restart invalidates unused codes. Keep codes private even after use; do not paste them into agent messages or issues.

One gateway broker can serve multiple Hermes profiles and paired Chrome profiles. Pairing links the issuing Hermes profile. Other profiles request `/sidecar-chrome link <name>`; you must select **Allow** in Chrome. Manage access under **Settings → Linked Hermes profiles**; use `chrome_target` to select a browser when a profile has several.

## Quick start

1. Open a harmless example page and ask: **“Read this page's heading and summarize the visible information.”**
2. Open the shield and inspect the default **Ask for risky actions** mode. Try **Ask for everything** to see action cards; ordinary reads still run without prompting.
3. Ask Hermes to fill a non-sensitive example form. Review the target and proposed action in the panel before approving. Deny anything unexpected.
4. Use **Pause** to block all browser tools, including reads. **Stop** cancels the current chat; it is not Pause.
5. Run `/sidecar-chrome doctor` in Hermes to check pairing, gateway, profile and cron configuration without changing state.

The settings labels describe the source revision you build. The earlier 0.4.5 settings screenshot is omitted here because its “YOLO — Never ask” wording predates the always-confirm download-open exception.

## Cron jobs and scripts

Keep the computer awake, Chrome running with Sidecar enabled, and the Hermes gateway running. The panel may be closed. In panel Settings, grant only the origins that job needs, for its Hermes profile. A job with an explicit `enabled_toolsets` list must include `sidecar-chrome`; `/sidecar-chrome doctor` identifies missing entries. Tools may be deferred behind Hermes tool search.

Use a prompt such as:

```text
Use only Sidecar for Chrome for browser work (toolset sidecar-chrome).
Discover chrome_* tools with tool_search if needed.
First call chrome_ready {origins:["https://example.com"]}.
If not ready, skip browser work and report data.fix.
Open a fresh agent tab with chrome_navigate {url:"https://example.com"}.
Read the page and report its heading. Close only the tabs opened by this run.
Follow error.remediation. Retry only retryable failures once after retryAfterMs;
never retry action_delivered or an uncertain mail attachment.
```

Unattended jobs operate on granted origins and the profile's own agent tabs by default. **May use my tabs** is an explicit additional permission for agent cron calls; scripts never use your tabs. Linked profiles start with **Unattended only** enabled, applying those rules even to their interactive requests. Actions needing an approval fail promptly with `needs_approval`, rather than waiting for a person. Password/payment/code fields, clipboard access and certain other actions remain always-ask for unattended work.

For deterministic or `no_agent` jobs, enable **Scripts may use this Chrome** for the profile (off by default). The plugin ships `atlas_sidecar_chrome_client.py`; doctor prints its location. Use `SidecarClient()` in Python, or pass JSON on stdin:

```sh
echo '{}' | hermes -p automation sidecar-chrome call chrome_ready -
```

Scripts use the gateway's authenticated command path and always follow unattended rules. **Allow unattended uploads** is a separate opt-in (off by default), bound to the configured `upload_dirs` folder set; the profile card says when a profile has upload folders but no one can approve its uploads. Every refusal names the setting or command that fixes it (`error.fix`, also shown in the decision log). For mail work, use `chrome_mail_open_tab`, `chrome_mail_ready` and the dedicated mail tools; do not substitute generic clicks. Detailed [cron, script and upload notes](CHANGELOG.md#operational-reference-carried-forward-from-the-pre-045-readme) and [mail-lane safety](docs/safety.md) cover permissions, readiness, attachments and uncertain results.

## Safety and privacy

Read [Safety](docs/safety.md), [Privacy](docs/privacy.md) and [SECURITY.md](SECURITY.md) before granting access.

- **Broad authority:** Sidecar has broad Chrome permissions and can act as your signed-in account. Pair only profiles you trust. Grants constrain unattended browser work, not all Hermes tools.
- **Reads and sharing:** ordinary reads are not prompted in either Ask mode. Page fields may be readable; sensitive-field redaction is heuristic, and screenshot pixels are not redacted. Page data/chat can enter Hermes history and your configured model provider.
- **No built-in telemetry or publisher-operated endpoint.** The extension talks to a local broker; sites you visit, Hermes and your model provider have their own data handling.
- **Approval is not a sandbox:** routine actions run without prompts in the default mode. YOLO skips ordinary action prompts and cross-site read-to-write checks; user-tab sharing warnings still ask, and opening a downloaded file always needs a fresh panel approval. OS file handlers can launch local applications or run code outside the browser; site grants never approve an open. Outside YOLO, cross-site read-to-write checks add protection, not a complete data-loss boundary.
- **Panel chats are browser-tool-limited** by a Hermes hook, not OS isolation. External-agent built-ins and automatic provider memory are outside that hook. Other Hermes chats and cron retain their configured tools.
- **Same OS user is not a security boundary.** Programs or agents with filesystem access can read local browser/Sidecar state. Use dedicated restricted profiles for sensitive work.
- **Mail lanes never send:** this applies to lane tools, not other mail clients, Hermes tools or a person's own actions. Drafts and uploaded attachments can already be stored on the mail server.

## Limits

- Chrome internal, store and protected pages cannot be controlled. No arbitrary page-JavaScript evaluation tool or debugger permission is provided.
- Observed user-used or unverifiable agent tabs are refused unattended; open fresh tabs and close stale ones yourself. Browser address-bar typing is not covered by the content-use guard.
- Agent workspaces normally keep five tabs, with a separate ten-own-tab ceiling per profile. Unsafe or stranded tabs are never automatically evicted; they still count toward the ceiling.
- Chrome's **Leave site?** prompts, page behavior and OS rendering can raise an agent window or defer background rendering. Sidecar does not guarantee no focus changes or universal hidden-window operation.
- The Outlook adapter depends on the site's UI and supports only its declared read/draft operations. Attachment success means finished name/size-chip and saved-draft UI evidence, **not server-side byte equality**. An uncertain upload must not be retried automatically. See [current acceptance scope](docs/testing.md) and [0.4.5 changes](CHANGELOG.md).
- There is no automatic rollback for browser effects, no protection against every prompt injection, and no machine-wide enforcement of browser grants or local-model-only settings.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Not running / disconnected | Run `/sidecar-chrome doctor`; start the correct gateway, enable the plugin, open Chrome and match broker ports. |
| Connected, chat unavailable | Enable the same profile's API server; check key, forwarding port and same-gateway listener ownership. Never put the API key in Chrome. |
| Pairing failed | Match ports; wait after rate limiting; generate a fresh code after a gateway restart. A different local extension ID needs `extra_extension_ids`. |
| “This isn't your Hermes broker” | Stop and identify the listener. Do not re-pair around the warning. |
| `needs_approval` in cron | Check profile grants and always-ask rules. Do not bypass a refusal with another tool. |
| `scripts_disabled` / missing tools | Enable script access in the panel / include `sidecar-chrome` in the job's toolset list. |
| `tab_unverifiable` / `user_used_tab` / `agent_tabs_full` | Open a fresh agent tab; close old agent tabs yourself. |
| `target_changed` / `action_delivered` | Reinspect the page. The first refused before dispatch; the second may already have acted and must not be retried automatically. |
| State not private | Doctor reports exact locations and permissions without changing them. Use a local private filesystem; never widen permissions to make it work. |

After updating unpacked files, select **Reload** in `chrome://extensions`. Pairings/grants normally remain, but old agent-tab provenance does not: use fresh tabs. See [detailed operational notes](CHANGELOG.md#operational-reference-carried-forward-from-the-pre-045-readme).

## Uninstall

1. Stop active work and run `/sidecar-chrome unpair [name]` in each relevant profile (name required with multiple pairings).
2. Remove Sidecar in `chrome://extensions` and optionally delete the extracted folder.
3. Run `hermes plugins remove atlas-sidecar-chrome` for the intended profile; restart that gateway separately if it remains loaded.
4. After every profile using it has stopped, optionally remove residual Sidecar state. On macOS this is under `<hermes root>/sidecar-chrome/` and each profile's `sidecar-chrome/`; on Windows it is `%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\`. Doctor prints the exact folder. Older Windows builds may also leave state in the Hermes home. Do not delete another profile's data or shared API keys. Hermes/provider history is separate.

## Development

Python 3.10+ and Node are development dependencies, not an extra runtime service. From a checkout with pytest available:

```sh
python3 -m pytest scripts plugins/atlas-sidecar-chrome/tests -q -p no:cacheprovider
node --test extension/test/
node --test extension/sidepanel/test/*.test.mjs
node extension/sidepanel/verify-vendor.mjs
python3 scripts/package_extension.py
python3 scripts/release_manifest.py --require-receipts
node --check scripts/e2e_harness.mjs
```

See [Testing](docs/testing.md), [Architecture](docs/architecture.md) and [release manifests](release/README.md). The manifest reads committed release-runtime files, binds plugin/extension hashes to exact-build receipts, and does not bind README/images. Packaging is deterministic and rejects undeclared extension files. Do not treat a local build or fixture screenshot as a published release or a new real-site acceptance run.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party notices, including the MPL-2.0 Public Suffix List. Not affiliated with or endorsed by Google or Nous Research. Google Chrome is a trademark of Google LLC.
