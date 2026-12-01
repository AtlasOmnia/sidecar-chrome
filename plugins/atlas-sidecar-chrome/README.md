# Sidecar for Chrome

by Atlas Omnia

Sidecar for Chrome lets Hermes work in your own, signed-in Chrome: read pages, click, type, manage tabs, and chat with
Hermes in Chrome's side panel. Actions you have not allowed ask for approval in the panel first, and every Hermes
profile gets only the sites you grant it.

This directory is the Hermes plugin (`atlas-sidecar-chrome`, toolset `sidecar-chrome`, 48 `chrome_*` tools,
stdlib-only Python). It talks to a companion **Chrome extension** that you load into Chrome yourself; Hermes does not
install it. The full documentation is the repository's [README](https://github.com/AtlasOmnia/sidecar-chrome#readme).

Platforms: macOS and Windows. Linux and WSL forwarding are untested.

## Requirements

- Google Chrome 140 or later, on the same computer as Hermes.
- Hermes Agent 0.23.1 or later, with a configured model and a running gateway (`hermes gateway run`). The plugin
  must load in the gateway process (`plugins.isolation: in_process`); CLI-only chats do not host its broker.

## Install

**1. Install the plugin.** From the Hermes plugin catalog, once the listing is live:

```sh
hermes plugins install atlas-sidecar-chrome --enable
```

Or directly from GitHub:

```sh
hermes plugins install https://github.com/AtlasOmnia/sidecar-chrome#plugins/atlas-sidecar-chrome --enable
```

Then start or restart the gateway (`hermes gateway run`).

**2. Load the extension.** Download `sidecar-chrome-extension-<version>.zip` and `SHA256SUMS` from
[Releases](https://github.com/AtlasOmnia/sidecar-chrome/releases) and check the zip (`shasum -a 256 <zip>` on macOS,
`Get-FileHash <zip> -Algorithm SHA256` on Windows). Releases are unsigned and have no attestations: the checksum shows
the file is intact, not who built it. Extract it into a permanent folder, open `chrome://extensions`, turn on
**Developer mode**, choose **Load unpacked** and select the folder that contains `manifest.json`. There is no Chrome
Web Store install and no automatic update.

**3. Pair.** In a Hermes chat of the profile you want, run `/sidecar-chrome pair`, then enter the code in Sidecar's
side panel within 10 minutes and choose **Pair**. Keep the code private. Other Hermes profiles ask with
`/sidecar-chrome link <name>`, and you allow them in Chrome.

**4. Check.** `/sidecar-chrome doctor` reports pairing, gateway, profile and cron setup without changing anything.

Panel chat is optional and needs Hermes's loopback API server with an `API_SERVER_KEY`; the
[README](https://github.com/AtlasOmnia/sidecar-chrome#2-enable-panel-chat-optional) shows the steps. The key stays in
Hermes and is never sent to Chrome.

## What it does

- **Approvals.** The default mode, **Ask for risky actions**, runs ordinary reads without prompting and asks before
  sensitive actions. **Pause** blocks every browser tool.
- **Site grants per profile.** Each Hermes profile works only on the sites you grant it in Sidecar's settings.
- **Cron jobs** use their own agent window and only granted sites. They never wait for an approval; a job that would
  need one is refused.
- **Outlook on the web.** The `chrome_mail_*` tools read mail and write drafts on read or draft lanes; they never
  send. Drafts can attach PDF files from folders you approved. An optional local-model-only mail policy refuses page
  reads unless every model route of the profile goes to an endpoint you allowed.
- No page JavaScript evaluation tool and no debugger permission. No telemetry and no self-updater.

## Safety

Read before you rely on it: [SECURITY.md](https://github.com/AtlasOmnia/sidecar-chrome/blob/main/SECURITY.md),
[safety and limits](https://github.com/AtlasOmnia/sidecar-chrome/blob/main/docs/safety.md) and
[privacy](https://github.com/AtlasOmnia/sidecar-chrome/blob/main/docs/privacy.md). In short: page data and chats may
reach your configured model provider and Hermes history; field redaction is heuristic and screenshots are not
redacted; programs running as the same OS user can read Sidecar's keys, so Sidecar is not a boundary against them.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party notices, including the MPL-2.0 Public Suffix List. Parts
are ported from Atlas Omnia's MIT-licensed Hermes for Chrome. Not affiliated with or endorsed by Google or Nous
Research. Google Chrome is a trademark of Google LLC.
