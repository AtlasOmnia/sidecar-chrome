# Sidecar for Chrome — build contract (v1)

> **Superseded in part by protocol 3 / security round 1.** This is the original
> build contract (wire protocol 1). The cron addendum
> ([CONTRACT-cron-mode.md](CONTRACT-cron-mode.md), protocol 2) and then
> [SECURITY-DECISIONS-R1.md](SECURITY-DECISIONS-R1.md) (protocol 3) and
> [SECURITY-DECISIONS-R2.md](SECURITY-DECISIONS-R2.md) (protocol 3.1) and
> [SECURITY-DECISIONS-R3.md](SECURITY-DECISIONS-R3.md) (protocol 3.2) and
> [SECURITY-DECISIONS-R4.md](SECURITY-DECISIONS-R4.md) (protocol 3.3) amend it;
> where they conflict, the newest decisions file wins. Each conflicting section below
> carries a "Superseded" note. The current design is described in
> [architecture.md](architecture.md), [safety.md](safety.md) and [privacy.md](privacy.md).

Product: **Sidecar for Chrome, by Atlas Omnia**. A native Hermes plugin `atlas-sidecar-chrome`
(toolset `sidecar-chrome`) plus a companion MV3 Chrome extension whose side panel is the Sidecar
web UI (Omnia Calm look, same family as Sidecar for Excel and Sidecar for LibreOffice).
First release claims **macOS and Windows**. License Apache-2.0, author/copyright "Atlas Omnia".

Port source: Atlas Omnia's own "Hermes for Chrome" (MIT). The plugin structure mirrors the
Sidecar for LibreOffice plugin; the Omnia Calm UI CSS is vendored from Sidecar for Excel
(pinned in `extension/sidepanel/UPSTREAM.json`).

What goes away from the port source: the Node browser-tools gateway (`src/gateway`), the native
messaging host, `mcp-bridge.js`/MCP workflows, and the side panel's direct Hermes API client.
Their job moves into the Hermes plugin. Nothing in v1 requires Node at runtime.

## Repository layout

```
plugins/atlas-sidecar-chrome/   Hermes plugin (Python, stdlib only + Hermes public plugin API)
  plugin.yaml  __init__.py  broker.py  ws.py  pairing.py  chat_bridge.py  tool_schemas.json
  skills/chrome-guidance/SKILL.md   (bundled skill, loaded as atlas-sidecar-chrome:chrome-guidance)
  tests/                             (pytest-compatible unittest tests)
extension/                      MV3 extension "Sidecar for Chrome"
  manifest.json  background.js  src/*.js|mjs  content-script.js  redaction-policy.js  icons/
  sidepanel/                         side panel UI (sidepanel.html/.js/.css + vendored Omnia CSS)
  test/                              node:test tests
docs/  catalog/atlas-sidecar-chrome.yaml  scripts/  README.md  SECURITY.md  LICENSE  NOTICE  CHANGELOG.md
```

The original build split the work into areas (plugin, extension runtime, side panel,
docs/packaging) with one owner each; this contract is maintained by the project lead.

## Broker (inside the Hermes gateway process)

- The plugin starts a loopback server on `127.0.0.1:<broker_port>` (config `broker_port`, default
  **8670**) **only in the gateway process** (same `_in_gateway_process()` test as the LibreOffice
  plugin: `_HERMES_GATEWAY == "1"` and `gateway.run` in `sys.modules`), only when `register_hook`
  and `on_unload` exist, closed on unload. Bind 127.0.0.1 only. The plugin launches no process.
- Every HTTP request: `Host` must be `127.0.0.1:<port>` or `localhost:<port>`, else 421.
  Extension endpoints require `Origin: chrome-extension://<paired extension id>`. CORS: echo only
  that exact origin; never `*`.
- State dir: `<HERMES_HOME>/sidecar-chrome/` (`pairing.json`, `command.key`), files 0600 on POSIX,
  best-effort user-only ACL on Windows. Never log tokens, keys or page content.

> **Superseded (state).** On macOS and Linux pairing state lives in the Hermes **root**
> (`<hermes root>/sidecar-chrome/pairing.json`) and command keys are per profile
> (`<profile home>/sidecar-chrome/command-<profile-slug>.key`); on Windows all of it lives in
> `%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\`, never in the Hermes home. Private
> permissions are a verified precondition: if they cannot be established the
> plugin refuses to write secrets (A5, A9). `pairing.json` holds every pairing's key and is as
> sensitive as all pairings together (round 2, F2). `/v1/pair` answers 403 unless the `Origin`
> is the shipped extension id or one listed in the plugin setting `extra_extension_ids`
> (round 2, P3).

### Pairing
- Hermes slash command `/sidecar-chrome pair` (user-initiated only; no tool can pair) creates a
  one-time code: 8 characters from `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, shown as `XXXX-XXXX`,
  valid 10 minutes, max 5 wrong attempts then void. `/sidecar-chrome status`,
  `/sidecar-chrome unpair`. The pair command works from any process: it writes the pending code
  (hashed) into the state dir; the gateway broker reads it.
- `POST /v1/pair` body `{"code":"XXXX-XXXX","extensionId":"<32 a-p chars>"}` → `{"token","profile"}`.
  Stored: SHA-256 of token + extensionId + createdAt. Failure → 401 `pair_failed` without saying why.
- All other extension calls: `Authorization: Bearer <token>`.

> **Superseded (pairing, A4 → protocol 3.3).** Codes are 12 symbols (`XXXX-XXXX-XXXX`, 60 bits),
> issued only while the broker is provably listening, at most one pending per profile, stored in
> clear in the private `pairing.json` (not hashed). The code never travels and nothing public is
> derived from it: the panel sends `{extensionId, nc, mac, label?, chromeProfile?}` with
> `mac = HMAC(PK, "pair|" + extensionId + "|" + nc + "|" + port + "|" + sha256(label) + "|" +
> sha256(chromeProfile))`, where `PK` is PBKDF2-HMAC-SHA256 of the code (600 000 iterations, salt
> bound to the extension id and `nc`) and `port` is the port the panel connects to; each `nc` is
> accepted once per code and a code once; the broker answers `{pairing, profile, label, ns, proof}`
> with no token and a proof that also binds `profile` and `label`, and both sides
> derive `T = HMAC(PK, "pair-key|" + nc + "|" + ns + "|" + port + "|" + pairing)` and keep only
> `K = HMAC-SHA256(T, "sidecar-chrome/k1")`. Attempts are limited by time per allowed origin, not
> "void after five"; no bearer is ever sent (A3). Residual: a listener present while the code is
> entered can test guesses offline at 600 000 PBKDF2 iterations each over 60 bits; the expiry does
> not bound that. See [architecture.md](architecture.md).

### Extension socket (commands to the browser)
- `GET /v1/extension/socket` → WebSocket upgrade (RFC 6455, stdlib `ws.py`; text frames,
  fragmentation, ping/pong, close; max message 16 MiB). Origin check applies.
- Protocol 1 auth: first client frame `{"type":"auth","token":"..."}` within 5 s, else 4401;
  server replies `{"type":"ready","protocol":1,...}`. One active extension socket.

> **Superseded (socket auth, A2/A7).** Protocol 3: `hello` (pairing id + client nonce) →
> `challenge` (server nonce + server proof, verified by the client before it sends anything else)
> → `auth` (client proof) → `ready`. No token on the wire. At most 4 unauthenticated
> connections, 4 KiB pre-auth budget, fragment-count limit. Several pairings may be connected at
> once (cron addendum). Older protocols are refused.

- Server → extension: `{"type":"command","id":"<uuid>","tool":"chrome.tabs.list","args":{...},"deadlineMs":<epoch ms>}`
  (protocol 2 adds `profile` and `caller`; protocol 3 adds `session`, an opaque plugin-set id per
  Hermes session, never from tool args).
- Extension → server: `{"type":"result","id":"<uuid>","ok":true,"data":<json>}` or
  `{"type":"result","id":"<uuid>","ok":false,"error":{"code":"<code>","message":"<text>"}}`.
  Codes the plugin maps to clear tool errors: `denied`, `paused`, `not_enabled`,
  `invalid_args`, `no_tab`, `tab_restricted`, `target_changed` (approved page/document/download
  changed or vanished before the action was dispatched; extension 0.2.4: a click that navigated its own tab succeeds with `navigated: true` instead, and a refusal after a click was delivered is `action_delivered`), `target_not_found` (no element matched a click or typing target, or a stale nodeId; nothing clicked or typed),
  `target_not_usable` (extension 0.2.3: the click target is hidden, invisible, disabled or not clickable; nothing clicked), `target_ambiguous` (a role=textbox
  wrapper holds several editable fields; nothing typed), `target_not_editable` (hidden, disabled, read-only,
  inside-an-editor or sensitive typing target; nothing typed), `editor_rejected_text` (a rich-text editor did
  not accept the text, verified by read-back), `busy` (approval queue full; also the broker's cap of 64 pending
  commands), `forbidden`, `failed`, and from the cron addendum `needs_approval`, `not_linked`,
  `outside_workspace`. The plugin always replaces the message with its own fixed text; unknown
  codes become `failed`. Messages never list pairing labels (B12).
- Either side may send `{"type":"ping","t":<ms>}`; reply `{"type":"pong","t":<same>}`. Extension
  pings every 20 s; server drops a socket silent for 60 s.
- Extension → server events (informational): `{"type":"event","name":"approval_pending"|"approval_resolved","id":"<command id>"}`.
- Default command timeout 90 s (approval prompts last up to 60 s); tool arg `timeoutMs` may lower it.

### Command endpoint (tool calls from non-gateway processes)
- Tool handlers in the gateway call the broker in-process. Elsewhere (e.g. `hermes chat` CLI)
  they `POST /v1/command`.
- Protocol 1/2: one shared `command.key` bearer; a separate challenge endpoint
  (`HMAC(key, nonce || "sidecar-chrome-v1")`) verified before the bearer was sent, with a 30 s
  per-process cache.

> **Superseded (command endpoint, A5).** One key per Hermes profile, in that profile's own home.
> The broker maps key → profile and never reads `profile` from the body. Every request does a
> fresh challenge on the same connection (MAC binds port, both nonces and the body hash; no
> cache) and the response carries a proof. The key is never sent. `caller` stays self-asserted
> within the profile.

- If the broker is unreachable: tool error "Sidecar for Chrome is not running: start the Hermes
  gateway with the atlas-sidecar-chrome plugin enabled." If no extension is connected: "Chrome is
  not connected: open Chrome and the Sidecar panel, or pair with /sidecar-chrome pair."

### Status and chat (side panel)
- `GET /v1/status` → plugin, profile, extension connection, chat availability.
- `POST /v1/chat` body `{"message","conversationId","tab":{"title","url"}|null}` →
  `text/event-stream` (`meta`, `delta`, `tool`, `done`, `error`). The plugin forwards to the Hermes
  API server `127.0.0.1:<api_server_port>` (default 8642) with `API_SERVER_KEY` read through Hermes
  (never sent to the browser, never logged), keeping the LibreOffice bridge's deadline/stop/secret
  handling.
- `POST /v1/chat/stop` body `{"conversationId"}`. `GET /v1/chat/history` optional (404 allowed).

> **Superseded (panel auth and chat, A3/A8/B11).** Panel requests carry
> `Authorization: Sidecar id=<pairing id>, ts=<ms>, n=<nonce>, mac=<HMAC(K, ...)>` (60 s window,
> replay cache); JSON responses carry `X-Sidecar-Proof`, the SSE `meta` event carries a proof; the
> panel ignores anything unproven. `API_SERVER_KEY` is sent only after the plugin proves the API
> listener belongs to its own gateway process; otherwise chat is unavailable. Round 2: the
> `/v1/chat` body is AES-256-GCM encrypted under a key derived from K, the panel makes a fresh
> signed status request before each chat post, `/v1/status` reports only the calling pairing's own
> label and links, and the tab title and URL (origin + path) reach the model under a fixed label
> saying they are untrusted page data. `GET /v1/chat/history` has no handler.

## Hermes tools

- Tool name = canonical name with `.` → `_` and camelCase kept lower-snake, prefixed `chrome_`:
  e.g. `chrome.tabs.list` → `chrome_tabs_list`, `chrome.clickByText` → `chrome_click_by_text`.
  The canonical name is what is sent.
- v1 tool set = every tool of the port source **except `chrome.debugger.command`**. 36 tools.
  `chrome.evaluate` stays and stays disabled by default in the extension settings.
  > **Superseded (round 1 integration).** `chrome.evaluate` is not available in v1: 35 tools, no
  > evaluate switch (see SECURITY-DECISIONS-R1.md, integration amendments).
- Schemas live in `tool_schemas.json`. The plugin validates args before sending; the extension
  validates again.
- `chrome.screenshot` returns a Hermes image result, or a PNG path under
  `<profile home>/sidecar-chrome/screenshots/`.
- `provides_hooks: [pre_tool_call]` (panel-chat tool fence). The extension's local action policy
  is the authority for approvals. The plugin never sends approval flags and cannot approve.

## Extension

- Name "Sidecar for Chrome", description "Sidecar for Chrome by Atlas Omnia: your Hermes agent in
  Chrome's side panel." Own manifest `key` (own extension id), so it can be installed beside
  Hermes for Chrome.
- Permissions: tabs, storage, scripting, sidePanel, downloads, downloads.open,
  clipboardRead, clipboardWrite, notifications, alarms (cron addendum adds tabGroups; security
  round 2 removed the redundant activeTab, since `<all_urls>` covers it).
  No nativeMessaging, debugger or identity. `host_permissions`: `<all_urls>`.
- Broker URL: `http://127.0.0.1:8670` default, changeable in panel Settings (port only).
- Preserved from the source: content-script tools, `redaction-policy.js`, `action-policy.mjs`,
  local-action-confirmation, approval modes (Ask everything / Ask risky (default) / YOLO), Pause,
  local decision log, the sender checks on the side panel runtime port, and their tests.
- Messages `sidecar:status` and `sidecar:paired`; listeners registered synchronously at worker
  load; reconnect backoff 1 s → 30 s plus a one-minute alarm; `sidecar:paired` and storage changes
  coalesced into one reconnect.

> **Superseded (Chrome version and storage, B6/B8).** `minimum_chrome_version` is **140**. If
> `chrome.storage.local.setAccessLevel({accessLevel: 'TRUSTED_CONTEXTS'})` fails, the worker
> fails closed (no broker connection) and the panel shows why. `sidecarPairing` holds the pairing
> id and K, not a token. Agent workspace ids are bound to a `chrome.storage.session` marker.

## Side panel UI

- Sidecar header: S icon, "Sidecar for Chrome" title, byline "by Atlas Omnia", theme toggle
  (Light/Dark, persisted, default Dark), connection dot, approvals shield.
- Screens: Pair (code from `/sidecar-chrome pair`, port under "Advanced"), Chat (streaming, Stop,
  new chat, "Use this tab" context chip), Settings (approval mode, broker port,
  unpair; cron addendum adds linked profiles and site grants).
- Omnia CSS vendored byte-identical with `UPSTREAM.json` + SHA-256 pins.
- MV3 CSP: all scripts local files, no inline scripts, no remote code.

## Build and test rules

- Python tests: `python -m pytest plugins/atlas-sidecar-chrome/tests scripts` with a Hermes venv
  Python (stdlib + pytest), fake `ctx` objects. JS: `node --test extension/test/`. Node only for
  tests and tools, never at runtime.
- Tests never start a real Hermes gateway, never contact a paid model and never touch a user's
  live Hermes profile or browser profile. Use a scratch `TMPDIR`.
- Every security fix ships with a failing-first regression test that asserts zero side effects.
