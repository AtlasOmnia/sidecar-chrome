# Security policy

Sidecar for Chrome (a Hermes plugin plus an MV3 Chrome extension) by Atlas Omnia.
Version 0.4.6.2 is published on GitHub (extension zip and `SHA256SUMS` on
Releases); only the latest release is supported. The plugin installs from the
Hermes plugin catalog (`atlas-sidecar-chrome`) once the listing is live, or
directly from this repository; the catalog entry pins the published commit.

## Reporting a vulnerability

Please report privately through GitHub's **Report a vulnerability** form on
<https://github.com/AtlasOmnia/sidecar-chrome/security/advisories/new> rather
than in a public issue. Include the affected commit, your platform (OS, Chrome
version, Hermes version), steps to reproduce and the impact you observed.

- Do not include real pairing codes, tokens, command keys, `API_SERVER_KEY`,
  cookies or personal page content. Use synthetic data and disposable profiles.
- We will acknowledge your report and agree a disclosure date with you.
- Test only against your own machines and accounts.

## Threat model (summary)

Sidecar lets a Hermes agent use a browser you are signed in to. It aims to keep
these parties from using that browser beyond what you allowed:

| Attacker | Defence |
| --- | --- |
| Web pages, including DNS-rebinding pages and pages with injected instructions | Host and Origin checks on the loopback broker; no web-accessible resources or external messaging; approvals and settings only from the genuine side panel; the read→write data-flow guard; tab context in panel chat is labelled as untrusted page data; the bundled skill treats page text and tab titles as untrusted data (advice to the model, not a control) |
| Other Chrome extensions | No external messaging; storage limited to trusted contexts (Chrome 140+, fail closed otherwise); `/v1/pair` refuses any extension id other than the shipped one and those the user lists in `extra_extension_ids`; broker requests need the pairing key |
| A program that takes over the broker port while Hermes is down, or listens on the port the panel uses | Protocol 3: the broker proves knowledge of the pairing key before the extension sends its first authenticated frame; signed panel requests and responses, none accepted with a timestamp older than the broker's start; panel chat bodies encrypted with a key derived from the pairing key. Protocol 3.3 pairing: a 60-bit code, no public code id, a PBKDF2-stretched (600 000 iterations) proof with the port, label and Chrome profile inside the request MAC and the profile and label inside the answer's proof, no secret in either direction (both sides derive the key; the answer carries no token), each nonce accepted once per code, a code usable for one successful pairing only, every pending code voided when the broker starts (a request captured while it was down can never be delivered), and codes issued only while the broker is reachable |
| Other OS users on the same machine | Private state files (POSIX 0600/0700 under the Hermes root, owner checked, no symlinks; on Windows all Sidecar state lives in `%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\`, never in the Hermes home, with owner and ACL checked from %LOCALAPPDATA% down, a protected ACL set at creation and verified on read, links and reparse points refused; `/sidecar-chrome doctor` prints the folder and checks it without changing anything); the plugin refuses to write secrets if that cannot be verified |
| An agent steered by page text (prompt injection), chat or unattended cron | Local approval modes and Pause; always-ask actions (sensitive fields and submits, clipboard read and write, upload, opening downloads, non-HTTP(S) navigation); no page JavaScript evaluation in v1; for cron, site grants are the only origins it may operate on and window focus is refused; downloads off for cron by default; a per-profile "Unattended only" switch, and cron rules for any caller other than exactly `chat`, `panel` or `cli`; a warning and a second confirmation for wildcard grants on known multi-tenant hosts; revocation invalidates authorizations already issued and is checked before each remaining Chrome effect (already-dispatched effects are not rolled back) |
| A Hermes profile not linked to this Chrome | Links are kept by the broker and added only by an Allow click in the panel; per-profile command keys (they separate profiles only from an agent limited to browser tools, see below); the request body cannot choose the profile |
| LAN peers | Loopback-only binding; plain-`http://` grants refused except loopback hosts |

Details: [docs/architecture.md](docs/architecture.md),
[docs/safety.md](docs/safety.md), [docs/privacy.md](docs/privacy.md) and the
decisions of security rounds [1](docs/SECURITY-DECISIONS-R1.md),
[2](docs/SECURITY-DECISIONS-R2.md), [3](docs/SECURITY-DECISIONS-R3.md) and
[4](docs/SECURITY-DECISIONS-R4.md).
These controls are covered by unit, fixture and cross-implementation tests (the
Python broker driven by the extension's own JavaScript).

Live status: builds up to security round 2 passed live runs on macOS (Chrome
for Testing 156 and 145) and on Windows 11 (Chrome for Testing 156 and 149, with
the per-user state location), including impostors at and after pairing, busy
versus impostor, replay after a broker restart, the read→write guard across a
worker restart and "Unattended only"; not every control was exercised live.
The round 3 build (protocol 3.2 pairing, the wider write classes, the Windows
folder identity and the rest) passed live runs on macOS and Windows 11. Round 4 passed its hash-bound macOS run. The R5 build at `a761da5` passed
`macos-r5-live` (45/45 and shipped harness 9/9 on each of CfT 156 and 145),
including concurrent scheduler profiles and profile-isolated windows.
Windows R5 product acceptance is recorded with the shipped-suite UTF-8 test caveat; not every rule was exercised live. Each run,
its receipt and what it covered: [docs/testing.md](docs/testing.md#live-acceptance-status).

## Known residual risks

- **Pairing time (protocol 3.3):** a program listening on the port the panel
  uses while you enter the code receives one pairing request and can test
  guesses offline at 600 000 PBKDF2 iterations each over a 60-bit code; the
  code's 10-minute expiry does not limit this. It gets no key any other way:
  the answer carries no secret, a request relayed to a broker on another port
  fails its MAC, and changing the label, Chrome profile or answered profile
  breaks the MAC or the proof. It cannot deliver that request later: it can
  hold the port only while no broker listens there, and a broker start voids
  every pending code (a code made before a Hermes restart is unusable; run
  `/sidecar-chrome pair` again). **A pairing key is derived from the code and
  public values of the exchange, so keep a code secret even after it was
  used**, and unpair any pairing you do not recognize.
- **Reads are not prompted** in Ask risky or Ask everything. Site grants are not
  an origin sandbox for interactive chat.
- The data-flow guard counts default visual feedback (`findElement` without
  `visual: false`), closing any tab, and activating, focusing, opening in the
  foreground or closing a visible tab (including a workspace-cap eviction) as
  writes, and rechecks window and tab topology right before the Chrome call.
  It classifies tool calls only: it does not see data
  leaving through a Hermes profile's other tools (terminal, web requests),
  through a site the agent both read and writes to, across sessions and
  profiles, or through channels no tool class captures (the timing and order
  of calls, a server seeing a download cancelled, a page observing that it is
  navigated away from). Which tab Chrome reveals after a close is predicted,
  not chosen. Its memory of reads is per session, 24 hours after the last read,
  bounded in size, and lost once no copy survives: a gateway restart alone is
  enough when the next write goes through a different paired Chrome (see
  [docs/safety.md](docs/safety.md)).
- `pairing.json` (macOS/Linux: in `<hermes root>/sidecar-chrome/`; Windows: in
  the per-user folder above) holds every pairing's key and pending codes in
  clear: it is as sensitive as all pairings together. Per-profile command keys
  separate Hermes profiles only from an agent limited to browser tools; within
  one OS account any profile or program that can read files can read every
  profile's key and `pairing.json`.
- Cron download reads return only per-profile Sidecar-started IDs with session
  provenance; other items are omitted even with my-tabs. Attended sharing of
  unattributed download metadata asks. Opening a download always requires fresh,
  request-bound panel approval, including in YOLO; site grants never cover it.
  OS handlers may launch applications or run code outside the browser. The
  download metadata is rechecked before dispatch; this is not a file-content
  sandbox or a guarantee against same-path file replacement outside Chrome.
  Unattended opens fail without opening anything. Cancellation retains its policy.
- Field redaction is heuristic; screenshot pixels are not redacted.
- `caller` (chat/panel/cli/cron) is self-asserted within a profile: a process
  holding a profile's command key can claim `chat`. Only that direction is
  open: any value other than exactly `chat`, `panel` or `cli` gets cron rules,
  and the panel's "Unattended only" switch forces cron rules for a profile.
- Site grants trust a whole origin, or with a wildcard a whole domain. For a
  wildcard over a multi-tenant host that is not a public suffix (such as
  `*.sharepoint.com`) the panel warns and asks twice only when the host is on
  its short list; others get no warning.
- Windows profile folders are named by a readable prefix and the full SHA-256
  of the exact profile name, with a `profile-name` record checked on open (a
  mismatch stores and reads nothing); profiles would share a folder name only
  on a SHA-256 collision.
- Release origin: the extension ID derives from a public manifest key and
  checksums show integrity, not origin; release signing/attestation is an open
  item. `scripts/release_manifest.py` binds a commit's plugin files and
  extension zip hash to the test receipts that tested those exact hashes. The
  repository's catalog file keeps `sha: TODO`; the entry submitted for the
  Hermes plugin catalog pins the published commit.

## Out of scope

- **Malicious code running as your OS user**, including inside the Hermes
  gateway process: another plugin, another Hermes profile with terminal or file
  tools, or any local program of yours. It can read Sidecar's state, command
  keys and your browser profile directly. Use separate OS accounts for real
  isolation.
- A compromised Chrome, OS, or Hermes installation; a malicious model provider.
- Actions you approved, or anything allowed in YOLO mode.
- Data the agent legitimately read being sent to the configured model provider.
- Denial of service by a local program (it can hold the port before the broker starts).
- Chrome versions below 140 (not supported).
