# Privacy

Sidecar for Chrome, by Atlas Omnia — 0.4.6.2, published on GitHub. Native plugin design: no
Node gateway, native host or Direct API. Updated for security rounds 1 to 4
([round 1](SECURITY-DECISIONS-R1.md), [round 2](SECURITY-DECISIONS-R2.md),
[round 3](SECURITY-DECISIONS-R3.md), [round 4](SECURITY-DECISIONS-R4.md)).
Round 1 behaviour passed a live macOS run; round 2 behaviour (marked "round 2") passed live runs on macOS and Windows 11 in
part (origin-only tab lists, encrypted chat bodies, labelled tab context, the
per-user Windows state folder) and is otherwise covered by unit and fixture
tests; round 3 behaviour (marked "round 3") passed live runs on macOS and Windows 11, and
round 4 browser behaviour (marked "round 4") passed the R4 macOS run; R5 at `a761da5` passed `macos-r5-live` on CfT 156 and 145, including
concurrent scheduler profiles. Windows R5 product acceptance at `a761da5` is recorded in `windows-r5-gui`; its shipped Python suite failed one UTF-8 pipe test, and the separately patched suites passed (see Testing). See
[Testing](testing.md#live-acceptance-status).

## Data flow

The extension sends requested browser results to the loopback broker at
`127.0.0.1:8670` inside the Hermes gateway over a mutually authenticated
connection (protocol 3, see [Architecture](architecture.md)). Panel chats reach
that broker with the body encrypted under a key derived from the pairing key
(round 2), then Hermes's loopback API server (default 8642) — only after the
plugin has proven that listener belongs to the same gateway process.
`API_SERVER_KEY` stays server-side. Optional tab context sends the tab's title
(at most 200 characters) and its URL without query or fragment, under a fixed
label that says they come from the page and are untrusted data (round 2), not
page contents; tool calls may then request snapshots, excerpts, images and
field values.

Local transport does **not** mean a local model. Inputs and outputs can enter
Hermes history and reach its configured model provider, under their own
retention and terms. Ordinary fields, URLs and screenshots can contain personal data.

## Profile window isolation

Each linked Hermes profile has its own unfocused agent window within this paired Chrome
profile, with a `Sidecar · <profile>` group. Window ids are stored per Hermes profile and bound
to the browser-session marker; they survive worker restarts, not browser restarts. Visibility
changes within one such window do not name another profile’s window as a write destination.
The current-window group setting is opt-in and shares visibility with other groups and user
tabs. Legacy groups migrate lazily: background members move on a tab open, while visible
legacy tabs wait until made background. Profiles remain boundaries for browser tools, not
for processes running as the same OS user.

## Permissions

| Permission | Purpose / data |
| --- | --- |
| tabs | Tab IDs, origins, active state; titles and full URLs only when a call asks for details (round 2) |
| scripting, `<all_urls>` | DOM/accessibility/frame/field operations on permitted pages. There is no `activeTab` permission: `<all_urls>` already gives host access to every page the tools act on |
| tabGroups | The agent workspace's tab group (`Sidecar · <profile>`) |
| storage | Pairing key K, pairing id, label, port; local safety state and log; links and grants; per-browser-session workspace marker |
| sidePanel | Pairing, chat, settings and local approval UI |
| downloads, downloads.open | Download metadata (file base name only, round 2), cancellation and opening downloads (opening always asks for each file, even in YOLO; OS handlers may run code outside the browser) |
| clipboardRead, clipboardWrite | Clipboard operations under policy; reads (including paste without explicit text) and writes always ask and are never covered by a site grant |
| notifications | Link requests and cron `needs_approval` notices (profile, action, punycode origin; no page content) |
| alarms | Reconnect after worker suspension |

Not requested: `identity`/`identity.email` (the browser's name comes from you,
default `Chrome`), `nativeMessaging`, `debugger`. `minimum_chrome_version` is
140. The background worker runs independently of panel visibility; content
scripts load on permitted pages and frames. Closing the panel is not Pause or
unpair. Page JavaScript evaluation is not available in v1.

## Storage and retention

In Chrome:

- `chrome.storage.local.sidecarPairing`: pairing id, the derived key K (not the
  pairing token), label, broker port, pairing time. Not encrypted by Sidecar;
  protect the browser profile and its backups. `chrome.storage.local` is limited
  to `TRUSTED_CONTEXTS` (extension pages and the worker) at every worker start;
  if Chrome refuses that, the worker does not connect and the panel says why.
- `hermesLocalControl`: Pause, approval mode, consent/schema state, and two
  decision logs: the last 200 routine entries plus a count of dropped entries,
  and a separate ring of approvals, denials and mode changes that routine
  entries cannot push out (round 2). Each entry holds time, tool, tab,
  sanitized origin, outcome, profile and caller. No arguments, page or field
  values, URL paths/queries, clipboard or file bytes.
- `sidecarAgentAccess`: links, site grants, "May use my tabs", "Unattended
  only" per profile (round 2), tab placement.
- Agent workspace ids, bound to a `chrome.storage.session` marker and discarded
  after a browser restart. The read→write guard's per-session list of origins
  read (origins only, no content) is kept in `chrome.storage.session` and lost
  when the browser restarts.

In Hermes (paths are per Hermes root and per profile; on Windows all Sidecar
state lives in `%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\`
instead, never in the Hermes home, with each profile's files under
`profiles\<profile slug>\`; `/sidecar-chrome doctor` prints the exact folder,
see [Windows state location](architecture.md#windows-state-location)):

- `<hermes root>/sidecar-chrome/pairing.json`, shared by every profile of that
  root: per pairing the pairing id, label, extension id, creating profile, K and
  links; pending pair codes **in clear** (not hashed: the broker needs them;
  removed when used or expired); revoked pairings for 30 days. Whoever can read
  this file can act for every pairing in it; see
  [Architecture](architecture.md#state-hermes-root-vs-profile-home).
- In the broker's memory only: per Hermes profile and session, the origins read
  (no content), for 24 hours after the last read (round 2).
- `<profile home>/sidecar-chrome/command-<profile>.key`: that profile's command
  key for tool calls from non-gateway processes.
- `<profile home>/sidecar-chrome/screenshots/`: fallback PNGs. Each save keeps at
  most the 20 newest and deletes Sidecar screenshots older than 24 hours (pruning
  happens on save, not on a timer). Treat them as sensitive.
- Files are created private: POSIX 0600 files / 0700 directories owned by you,
  no symlinks in the chain; Windows a protected ACL for your account, SYSTEM and
  Administrators, read back after applying. If that cannot be established and
  verified (for example on FAT/exFAT, a network share or an external volume that
  ignores ownership) the plugin **refuses to write secrets** and reports why.
  On Windows the folder chain from %LOCALAPPDATA% down is checked (others may
  read %LOCALAPPDATA% and the shared `Atlas Omnia` folders but not add or change
  entries; the Sidecar folders themselves are private), and files are created
  with the private ACL in place. These checks ran on real NTFS in an elevated and
  a non-elevated token; `/sidecar-chrome doctor` shows them without changing
  anything.
- Tool results are passed to Hermes; Sidecar cannot erase copies in Hermes
  sessions, other components' logs, backups or model-provider systems.

No built-in analytics, advertising, telemetry, crash reporting or
author-operated endpoint. Sites and downloads still contact their servers;
model calls are not anonymous.

## What each party can see

| Party | Can see / do | Cannot |
| --- | --- | --- |
| A web page you or the agent open | Its own content; whatever the agent types or pastes into it; it can try to steer the agent with text (prompt injection) | Call the broker or the extension's controls; approve anything; read other tabs |
| Other Chrome extensions | Their own permissions | Talk to Sidecar (no external messaging); approve; use the broker without K |
| The Hermes model and its provider | Tool results the agent requested (page text, field values, screenshots, tab titles and URLs), panel chat | Your pairing key, `API_SERVER_KEY`, command keys; pairing labels in tool errors |
| A Hermes profile linked to this Chrome | Browser tools under your mode, its grants and (cron) its workspace | Links or grants it was not given; other profiles' grants |
| A Hermes profile not linked | Nothing in this Chrome (`not_linked`) | — |
| Another OS user on the machine | Nothing, if file permissions hold | Read the state files; impersonate the broker after pairing (protocol 3) |
| Any program running as **your** OS user | Everything Sidecar stores (state files, command keys, browser profile) | Out of scope: see [SECURITY.md](../SECURITY.md) |
| A program on the port the panel uses (for example while Hermes is down) | Connection attempts and signed requests it cannot reuse after the broker starts; if it is listening while you enter a code, one pairing request whose offline test costs 600 000 PBKDF2 iterations per guess over a 60-bit code (round 4, protocol 3.3); it cannot deliver that request later, because a broker start voids every pending code (a pairing key depends on the code: keep used codes secret); panel chat bodies only as ciphertext | Get a key from the pairing exchange without the code (the answer carries no secret, and a request relayed to a broker on another port fails); change the pairing's label or linked profile; reuse a request the broker already saw; get commands, readable chat or a reusable secret after pairing |

## Redaction and choices

[Field redaction](field-value-redaction.md) is heuristic, not a pixel filter.
Ordinary values (including many names, emails and phone numbers) remain
plaintext. `chrome_clipboard_read_text` returns metadata only. Paste without an
explicit `text` argument reads your clipboard: it always asks, and approving it
can put your clipboard text into the page and the result. Whatever the agent
pastes or types into a page becomes readable to that page's scripts and to
later reads; the paste card says so (round 4). Screenshots can
expose data outside the heuristics; never use them to evade redaction.

Deny actions, use Ask everything, Pause browser control, unpair in Hermes or
remove the extension. Pause is not revocation;
unpair is not erasure. Removing the extension clears its storage; separately
review Hermes state, screenshots, backups and provider history. See the README
uninstall steps. Report privacy issues as described in
[SECURITY.md](../SECURITY.md), without tokens or personal page data.
Atlas Omnia is not an official Google or Nous Research component.
