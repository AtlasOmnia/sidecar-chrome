# Sidecar for Chrome — v1 addendum: unattended (cron) mode

## R30 cron reliability amendments (extension 0.3.0, plugin 0.3.0)

- **Connection wait.** An unattended command (cron or script) that finds its linked Chrome disconnected waits
  up to `connect_wait_seconds` (default 45, at most 60; at most half the command deadline, keeping 5 s) for it to
  connect, then fails `not_connected`. No wait when no pairing links the profile (`not_linked`). Scripts also
  wait for the extension's `links` frame (features). Attended callers wait at most 10 s.
- **Readiness.** `chrome_ready` / `POST /v1/command {tool:"sidecar.ready"}` returns a verdict, never page data.
  Broker -> extension `{type:"readiness", id, profile, client, origins}` (only to a `ready-v1` extension);
  extension -> broker `{type:"readiness_result", id, linked, paused, scripts, grants:{origin:bool}, version}` for
  that profile and the asked origins only (at most 10).
- **Workspace recovery.** A cron `chrome.navigate` whose `tabId` names this profile's own tab (or a tab of a
  previous browser/extension session) with unknown provenance is executed as `chrome.navigate` without `tabId`:
  a fresh workspace tab, with the same grant check, cap and eviction plan. The named tab is not updated, read,
  adopted or closed; the answer adds `replacedTabId` and `recovery: "fresh_tab"`. `used` tabs keep refusing
  `user_used_tab`; tabs outside the workspace keep refusing `outside_workspace`.
- **Retry metadata.** Plugin answers add `retryable`, `retryAfterMs` and `remediation` (and `neverRetry` for
  `action_delivered`) to every failure; codes and messages are unchanged.
- **Keepalive.** 30 s alarm, reconnect backoff capped at 5 s, a silent socket is dropped on the alarm.

## R17 availability and persistence amendments

A newly created own tab is tracked and read-protected in memory before its first
provenance write; joined members are likewise retained as read-protected candidates
before any write (group membership alone does not confer agent-created ownership).
An unknown known member never falls back to ordinary user-tab read policy: cron
refuses direct reads, or omits it from detailed lists with a per-tab note; attended
reads require a sharing card. The five-tab cap counts working tabs, not stranded
unknown tabs. Those remain protected and are never evicted automatically. All known
open own tabs, including unknown/stranded tabs and moved own tabs, count toward a
separate ten-tab ceiling per profile; creation at the ceiling refuses
`agent_tabs_full` and tells the user to close agent tabs. Total initial membership
loss before any durable write is a separate limitation: no storage failure or
user move is needed; cron gains only what “May use my tabs” already permits for
ordinary user tabs (nothing when off). See `safety.md`, “Exact residual”.

While the worker is alive, complete inactive all-frame verification refreshes the
own tab's document identity on load completion, own navigate/reload and replacement
restore. A document that changes while the worker is down is not silently adopted.
First-probe failure is per-call, verified identities are cached in worker memory,
and unchanged records are not rewritten. Changed identity persistence is scheduled
outside the final activation-probe/effect gap. Latch/used and journal/history writes
are independent: the second is attempted after first-write rejection or timeout,
and either durable source is honoured. Confirmed absent tracked IDs are pruned;
forgetting works before load; startup pending-key cleanup requires Chrome-confirmed
absence. See README.md for `tab_unverifiable` recovery after a gateway restart.

## User-used agent tabs (R15)

Quarantine is a lasting tab property, not a document property. Session storage
records tab ID + window ID and an epoch. Any activation probe observing sticky
activation, or a trusted keydown, beforeinput/input, pointerdown, mousedown,
touchstart, change, paste, drop or compositionstart/update/end observed by a content script in any
frame, marks the tab. Content listeners start at document_start. Worker probes
persist the mark before permitting any further Sidecar effect. Observed input also
sets the per-document isolated-world `sidecarUserUsed` flag synchronously; probes
and content-side read checks consult it as well as sticky activation. Unacknowledged
marks retry with bounded backoff and on worker reconnect. Before any epoch read,
an epoch-independent local read preserves prior workspace/profile metadata and the
per-tab pending-use latch is written. A failed later mark write invalidates only that tab; individual
storage awaits are bounded so other tabs are not blocked forever. Marks survive
navigation, reload, history traversal, discard and worker restart; only tab removal
clears them. A moved tab retains its used state. Session-bound read-protected
workspace history is independent of current ownership/group membership: ungrouping
does not declassify a previously discovered workspace tab. Newly discovered IDs
remain dirty until saving commits; guarded decisions retry a dirty save and refuse
`tab_unverifiable` if it fails. A monotonic session protection journal is written
before the local workspace save. R17 first commits a per-tab workspace provenance
record, before journal/history, grouping or a successful guarded member read. Every
used/unused/pending record written for a known member carries `workspace: true` and
its owning `profile`; any such durable record restores read protection independently
of the journal/history. Replacement identity transfers obey the same rule. Exact
write-failure rules and the never-persisted first-membership/new-document residual
are documented in [safety.md](safety.md#durable-write-failure-rules-r17).
Membership lookup errors fail closed rather than downgrading a tab to ordinary
user-tab metadata; an absent tab is not forgotten before its removal event.
Unused records store the top-frame documentId from a live all-frame probe and
refresh it after successful verification. In a new worker lifetime, an unused
record is trusted only when that same document is still present and a live
all-frame probe proves inactivity. A changed, unavailable or unverifiable document
is unknown even if the first use-latch write never committed. Within a worker,
observed use is latched in memory before awaiting storage. Unchanged untouched
documents remain available after restart. Used records remain used. Missing epoch/provenance after
extension reload/update is unknown, not unused; pre-existing recorded agent IDs
remain read-quarantined, but are not reclaimed as owned workspace tabs.

Chrome tab replacement transfers the mark, unused provenance, tracked ID and
read-protected history to the successor ID (including late input notifications).
Replacement tabs count against the cap. An intact unused record permits guarded
activation or explicit reload of a discarded tab; Chrome can leave a hidden tab
unloaded after activation alone. Page reads still require a restored, verifiable
document. Discarded tabs are not automatic eviction candidates.

Chrome 140/141 remain supported: their document activation can reset on navigation,
but the tab mark does not. Chrome 142+ activation carryover is not relied upon.
No minimum-version increase is needed for this mechanism. Probes request
injectImmediately; unavailable/restricted/frozen frames remain fail-closed.
`tab_unverifiable` means safety could not be checked; `user_used_tab` means use was
observed. These are different reasons, not interchangeable claims about typing.

Detailed lists guard the actual serialization candidates. Title/URL predicates
are evaluated only after the guard; quarantined cron tabs do not match either
predicate and produce no distinguishing error. Attended list approvals name each
workspace tab and bind its document ID; replacements require fresh approval.
Window/non-content filter scope is applied before probing.

Cron download list/wait returns only IDs recorded from Sidecar-initiated
chrome.downloads.download calls for that Hermes profile in session storage. The
current public tool surface does not initiate downloads, so page/browser downloads
are unattributed and omitted. Attended sharing of other download metadata requires
a card naming the items. Session loss drops download attribution. This does not
quarantine copies of data in another tab, server-side drafts, or global clipboard
contents. A delivered action whose result is subsequently withheld returns
`action_delivered`: do not retry it automatically.

When Sidecar observes in-page use of an agent tab, it will not read that tab without asking;
crons skip them (`user_used_tab`). This applies to every profile's agent workspace,
including page text, ordinary field values, find results, frame metadata, tab details
and screenshots. Each content frame checks sticky user activation synchronously in
the task that serializes its output. Activated or unverifiable frames contribute
only a refusal marker; any such frame refuses the whole read. Screenshots are
non-atomic: all-frame probes run before and after capture, and an unsafe image is
discarded. An attended approval explicitly shares the current contents once, even
in YOLO. Reads of your own non-workspace tabs retain their existing behaviour.

Clicks (including links and submit buttons), typing, keys and other page writes,
and explicit close/navigation/reload of **any** tab, also check activation. Cron
refuses activated or unverifiable targets; attended callers get a warning approval.
Automatic eviction never offers an unsafe override (`cap_reached_user_used_tabs`).
Frozen, discarded or uninjectable tabs cannot be verified: cron never reads,
closes or evicts them; creation refuses if no verified-inactive candidate remains.
Blank agent tabs are created as `about:blank`. Chrome cannot inject there: only
a locally recorded, agent-created, never-navigated blank may depart or be evicted
without a probe. Any navigation/loading event clears that provenance; worker
restart loses it and fails closed. This exception never authorizes page reads.

Cost: a cron loses a touched agent tab until you close it yourself; create a fresh
agent tab for unattended work. This is deliberately conservative, not a field-name
redaction heuristic. Page-driven self-navigation, self-reload and `window.close()`
can still raise prompts and bring the agent window forward. Quarantine protects
reads of that tab after use is observed; it does not protect copies in another tab
or prevent browser/page-driven effects. Browser UI/omnibox input is not observed
by content-script event listeners and is not covered by this promise; never use an
agent window for private address-bar searches. Chrome provides no atomic activation/topology/
mutation transaction; the trigger-side final-sample gap remains.

> **Superseded in part by protocol 3 / security round 1.** This addendum (wire
> protocol 2) is amended by [SECURITY-DECISIONS-R1.md](SECURITY-DECISIONS-R1.md) and
> [SECURITY-DECISIONS-R2.md](SECURITY-DECISIONS-R2.md),
> [SECURITY-DECISIONS-R3.md](SECURITY-DECISIONS-R3.md) and
> [SECURITY-DECISIONS-R4.md](SECURITY-DECISIONS-R4.md); where they conflict, the newest
> decisions file wins. Conflicting sections below carry
> a "Superseded" note. Current behaviour: [safety.md](safety.md),
> [architecture.md](architecture.md), [privacy.md](privacy.md).

Product decision (2026-11-24): v1 includes an unattended mode so Hermes cron jobs of any profile
(the motivating example: a moderation profile) drive the user's already-running, logged-in Chrome
instead of Hermes's own browser, without opening a new window on each run, and without the
risky-action prompts that nobody is there to answer. This addendum extends
[CONTRACT.md](CONTRACT.md); where they conflict, this file wins for the topics below.

Examples use a profile `main` that pairs the browser and a profile `moderation` that runs the
cron job.

## 1. One shared broker for all Hermes profiles

- A multiplexed gateway serves every profile from one process. Each profile that enables
  `atlas-sidecar-chrome` loads the plugin, but only ONE broker may listen on `broker_port`.
  The plugin resolves the calling profile from Hermes's session context and the profile home
  passed to the plugin context; cron runs are tool calls inside the gateway (cron session
  variable in a context variable).
- Process-wide singleton hub: the first registering profile starts the broker; later profiles
  attach; each profile's `on_unload` detaches; the broker closes when the last profile detaches.
  The hub survives the plugin being imported under different module names (it is stored on a
  stable process-wide object, `sys.modules.setdefault("atlas_sidecar_chrome_hub", ...)`).
- Broker state lives in the Hermes ROOT: `<hermes root>/sidecar-chrome/`
  (`hermes_constants.get_default_hermes_root()`). A profile-local pairing is migrated if present.
- Every command carries the calling `profile` (resolved by the plugin, never taken from tool
  args) and a `caller` of `chat` | `cron` | `panel` | `cli` when knowable.

> **Superseded (command key, A5).** `command.key` is no longer one per broker: each profile has
> `command-<profile-slug>.key` in its own home `<profile home>/sidecar-chrome/`, and the broker
> derives `profile` from the key. Commands also carry `session` (B3).

## 2. Pairings, links and routing

- A pairing = one Chrome profile's extension instance (own key, own socket). Several Chrome
  profiles may be paired at once (e.g. one per account). Each pairing has a user label, 1–40
  characters: the name typed on the panel's Pair screen, else the label given to
  `/sidecar-chrome pair <label>`, else `Chrome`. The extension has no identity permission and
  never reads the Chrome profile's email.
- A pairing is created from a Hermes profile (`/sidecar-chrome pair [label]`) and is linked to it.
  Another Hermes profile asks for access with `/sidecar-chrome link <label>`; the panel shows
  "Hermes profile `moderation` wants to use this Chrome — Allow / Deny" (Deny is the emphasized
  button); only a trusted local click in the panel adds the link. `/sidecar-chrome unlink
  <label>`. The panel Settings list linked profiles with Remove.
- Routing: profile config `chrome_target` (plugin setting, label) picks the pairing; if unset and
  the profile has exactly one linked pairing, use it; otherwise a clear tool error. Optional tool
  arg `target` (label) is allowed only among the profile's linked pairings.

> **Superseded (errors, B12).** Tool errors shown to the model never list pairing labels.

## 3. One reused unfocused window per Hermes profile

- Per (pairing, Hermes profile) agent workspace: a tab group titled `Sidecar · <profile>` in its OWN
  dedicated agent window created on first use, unfocused (`focused:false`), and REUSED across
  runs (recreated only if closed). Agent-created tabs go there with `active:false` unless the
  user's chat asks otherwise. Sidecar does not request window focus for cron.
  Chrome can itself foreground a beforeunload prompt; the R13 activation guard
  below blocks cron close/navigation/reload that could trigger this on user-used
  agent tabs. This is not an unconditional OS focus guarantee. Panel Settings option:
  "Agent tabs: separate window per Hermes profile (default) / tab group in my current window (opt-in)".
  The opt-in shares visibility with user tabs and other groups; cron cannot activate inactive tabs there.
  E2/X2 visibility writes are derived only from the target window, never another profile’s separate window.
  Existing shared-window workspaces migrate lazily on the next tab open: background members move to
  their profile’s new window; a visible legacy tab stays until made background, then a later open
  migrates it. Migration never switches the old window’s visible tab or moves another profile’s tabs.
- Commands from `caller: cron` may only target tabs inside that profile's workspace (or tabs they
  created this run); they cannot read or act on the user's own tabs unless the profile has the
  local "may use my tabs" permission (off by default).
- Tab hygiene: cron may close own workspace tabs only after all-frame sticky
  activation is verified inactive, including the last tab of its own window.
  Explicit navigation and reload use the same rule: they can trigger beforeunload
  too. Activated or unknown tabs refuse `cap_reached_user_used_tabs`; close them
  yourself. Eviction for ALL callers selects the oldest verified-inactive
  background agent tab; if none exists, creation fails closed. A fresh activation
  check runs in the serialized visibility queue immediately before dispatch.
  Attended close/navigation/reload of activated or unknown agent tabs needs an
  explicit approval even in YOLO. Its card says the page may ask 'Leave site?',
  Chrome may bring the agent window forward, and typing goes there until the
  user clicks back. Sidecar neither answers nor suppresses that browser prompt.
- Screenshots of background tabs: Chrome's `captureVisibleTab` needs the tab to be active in its
  window; in the agent window the tab is activated without requesting window
  focus. Chrome itself can still foreground a page prompt after a separately
  approved attended action; no absolute native-focus guarantee is made. Captures are paced globally across all profile windows for Chrome’s
  shared capture quota; expiry/revocation while queued is checked before any activation.

> **Superseded (workspace identity, B6).** Workspace window/tab/group ids are bound to a
> per-browser-session marker in `chrome.storage.session`; after a browser restart they are
> discarded and a clean workspace is created on demand. Screenshot capture is serialized per
> window with an active-tab postcheck (B11).
>
> **Superseded (round 2, G2/G4/G5).** `windows.focus` is always refused for cron, with or without
> "may use my tabs". Tab and window lists return origins only unless the call passes
> `includeDetails: true` (a read of every returned origin); cron gets details only for granted
> origins. A per-profile "Unattended only" switch in the panel (on by default for profiles linked
> through a link request, off for the pairing's creator) makes every request of that profile
> count as `caller: cron`.

## 4. Per-profile site permissions (unattended approvals)

- Local permission, set ONLY in the panel (trusted click, same sender rules as approvals), never
  by the agent, broker or tool args: for a (pairing, Hermes profile) pair, a list of site origins
  (scheme+host, optional wildcard subdomain, e.g. `https://*.example.com`) where that profile's
  risky actions run without asking.
- Grants do NOT cover: password/payment/one-time-code fields, clipboard read, file upload,
  opening downloads, evaluate, navigation to non-HTTP(S) URLs. Those still ask (and therefore
  fail when unattended). 0.2.0 exception (opt-in, per profile): with "Unattended uploads on
  granted sites" on, a cron upload of a file the plugin read from the profile's `upload_dirs`
  into its own agent tab on a granted origin runs without asking (docs/safety.md, "Scripts and
  unattended uploads").
- Cross-origin navigation is granted only when the destination origin is also in the grant list.
- Decision log entries: `auto-approved (site grant: <profile>)`. Pause still blocks everything.
  YOLO remains separate, but downloaded-file opens always require per-request
  panel approval even in YOLO: OS handlers can execute code outside the browser,
  so unattended opens fail rather than using a site grant.
- When a cron command needs approval it cannot get, it fails fast (no 60 s wait) with error code
  `needs_approval` and a message naming the site and action, and a Chrome notification
  "moderation's cron needed approval for <action> on <origin>" (no page content).

> **Superseded (grants, B1–B5, B9, B10).**
> - **Cron sandbox:** for `caller: cron`, grants define where a cron may operate *at all*: every
>   tool that reads or acts on page content or navigates (screenshots and DOM reads included)
>   runs only on tabs whose current origin is granted for that profile, else `needs_approval`.
> - Never grant-covered, in addition to the list above: paste without an explicit `text`
>   (a clipboard read; cron fails before any clipboard or DOM access), clipboard write (any
>   caller), and submits on password/payment/OTP pages regardless of destination. `evaluate` is
>   not available in v1 at all.
> - Read→write data-flow guard: a write to a destination that is not granted asks in Risky and
>   Everything whenever the session read content from any other origin (see the integration
>   amendments in SECURITY-DECISIONS-R1.md); for cron it runs only if the destination is granted.
> - Downloads (R15 supersedes the former all-or-nothing rule): cron list/wait omits
>   every item without this profile's Sidecar-started provenance, even with my-tabs.
>   Attended reads of other items need a named-download card. Cancel/open retain
>   separate policy. Download results carry only the file's basename.
> - Grant input rejects wildcards on any suffix in the full Public Suffix List (round 2) and
>   plain `http://` except loopback hosts.
> - Notifications: at most 3 per profile per 10 minutes, then one summary; punycode hostnames.
>   The log keeps 200 entries plus a dropped-entry counter.

## 5. Status and docs

- `/sidecar-chrome status` lists pairings (label, connected, linked profiles) visible to the
  calling profile. `/v1/status` adds `pairings` (label, connected) for the panel.
- README section "Use with Hermes cron jobs" with the moderation example (link, grant, set
  `chrome_target`), the always-ask list, and the requirement that the computer is awake with
  Chrome running.
- Out of scope for this build: changing any live cron job, live profile config, or live gateway.

## 6. Wire additions (protocol 2)

> **Superseded (transport, A2/A3/A6).** Protocol 3 replaces the auth frame below with the
> `hello` / `challenge` / `auth` handshake (no token on the wire) and makes links
> broker-authoritative: the broker's link set per pairing is the creating profile plus links the
> panel allowed in answer to a broker-issued `link_request`; an extension `links` frame may only
> remove links. See [architecture.md](architecture.md).

- Auth frame: `{"type":"auth","token":"...","label":"<pairing label>","chromeProfile":""}`
  (`chromeProfile` is always empty: the extension has no identity permission).
  `ready` gains `"protocol":2,"profiles":[...]`.
- Extension → broker, after `ready` and whenever changed: `{"type":"links","profiles":["main","moderation"]}`.
- Broker → extension link request (from `/sidecar-chrome link <label>`):
  `{"type":"link_request","id":"<uuid>","profile":"moderation"}`; the panel asks the user;
  extension replies `{"type":"link_result","id":"<uuid>","profile":"moderation","allowed":true|false}`
  (followed by an updated `links` frame when allowed). Unanswered after 120 s → not linked.
- Command frame gains `"profile":"<hermes profile>","caller":"chat|cron|panel|cli|unknown"`.
  The extension enforces workspace scoping (section 3) and site grants (section 4) from these.
- New result error codes: `needs_approval` (unattended, approval required and not granted),
  `not_linked` (profile not linked to this pairing), `outside_workspace` (cron touched a user tab).
- Multiple pairings: pairing.json holds a list of pairings; `/v1/pair` with a label that exists
  replaces that entry; labels are unique, 1–40 chars. Pair-code creation records the creating
  profile, which becomes the pairing's first link (`/v1/pair` response includes `"profile"`).
- `/v1/status` adds `"label"`, `"links"` and `"pairings":[{"label","connected"}]`.

## Implementation notes (plugin side, protocol 2)

- pairing.json entries carry `profile` (the creating Hermes profile). Pending codes are kept per
  creating profile. A protocol-1 file is read as one pairing labelled `Chrome`.
- `/v1/pair` body: `code`, `extensionId`, optional `label`, `chromeProfile` (always `''`). Label
  order: body `label` > label given to `/sidecar-chrome pair <label>` > `Chrome`. An invalid label
  is a plain `pair_failed`. The response adds `"label"`.
- The auth frame's `label` is informational: the broker uses the stored label of the pairing.
- Routing order: tool arg `target` > (panel chats) the panel conversation's own pairing >
  `chrome_target` > the single linked pairing. Broker-local codes `no_target` (several linked)
  and `unknown_target` (no such label).
- `needs_approval` results may carry `error.origin` (`http(s)://host[:port]`) and `error.action`
  (tool-like token); when both validate, the fixed message names them, else fixed text only.
- `/sidecar-chrome unlink <label>` has no wire frame: it is a Hermes-side restriction stored in
  pairing.json that removes the profile from that pairing's effective links. The extension's own
  list changes only in its panel (Remove). `/sidecar-chrome link` returns at once and works only
  in the gateway process.
- Panel chat goes to the API prefix of the pairing's creating profile (`/p/<profile>`); if that
  profile is not loaded, status reports chat unavailable and `/v1/chat` answers 503.
- `GET /v1/status` accepts a missing `Origin` (Chrome omits it on extension-page GETs); a present
  Origin must match the pairing. Every other extension endpoint requires it.

> **Superseded (protocol 2 notes).** Pairing follows protocol 3.3 (no code id, no secret in the
> pairing answer, port, label and profile bound into the MAC and proof, single-use nonces; attempts limited
> by time per allowed origin; see [architecture.md](architecture.md)). `/v1/command` never takes
> `profile` from the body (A5). Errors never append labels (B12). `/v1/status` and every other
> panel request are signed (A3); `/v1/status` returns only the calling pairing's own label and
> links, not a `pairings` list of every pairing (round 2, T4). `/sidecar-chrome unlink` removes
> the link from the broker's authoritative link set in `pairing.json` (there is no separate
> "Hermes-side restriction"); adding it back needs a new link request allowed in the panel.
